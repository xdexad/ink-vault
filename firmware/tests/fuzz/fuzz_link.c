/* Stateful fuzzer for the device side of the companion link: frame receive
 * (COBS, CRC, lengths, overflow), dispatch and the v4 FILL commands with the
 * fill policy, against a fake vault (stub/fuzz_stubs.c). The input is a
 * program of operations (structured FILL_BEGIN/FIELD/END, POLL, raw frames,
 * raw bytes, time, owner answers, lock / USB reset). The firmware sources are
 * included into this file so their static state can be reset per input.
 *
 * Oracle (stub/fuzz_stubs.c): no typing without approval, only the approved
 * entry's values, only for an entry whose host matches the page host exactly
 * (or its "*.base" wildcard), never while locked, at most the approved number
 * of fields, no secret in any response or on any screen; ASan/UBSan catch
 * memory errors. */
#include "../../inkvault_cmake/app/link/link_fill.c"
#include "../../inkvault_cmake/app/link/link_secure.c"

#include "../../inkvault_cmake/app/link/link.c"

#include <stdio.h>
#include <stdlib.h>

#include "fuzz_model.h"

typedef struct { const uint8_t *p; size_t n, i; } rd_t;
static uint8_t next(rd_t *r) { return r->i < r->n ? r->p[r->i++] : 0u; }

static const char *const domains[] = {
  "northwind-bank.localhost", "northwind-bank-login.localhost", "devhub.localhost", "evil.github.io",
  "victim.github.io", "mail.example.co.uk", "evil.example.co.uk", "example.co.uk", "co.uk", "app:openvpn",
  "app:", "app:openvpn ", "192.168.1.1", "1.1", "xn--nrthwind-bank-q7b.localhost", "a..b", ".", "-",
  "northwind-bank.localhost.evil.com", "localhost", "b.c.d.example.com", "NORTHWIND-BANK.LOCALHOST",
  "wild.localhost", "a.wild.localhost", "x.a.wild.localhost", "evilwild.localhost", "*.wild.localhost",
  "eshop.localhost", "checkout.payments.northwind-outdoor-supply.localhost",
  "a-very-long-shop-label-without-dots-that-cannot-wrap.example.localhost",
};
static const char *const looks[] = {
  "", "Northwind Bank", "northwind", "a", "Bank", "DevHub", "Victim", "  ", "VPN", "Router",
  "A very long entry title that does no",
};
static const uint8_t type_pool[] = { 0, 1, 2, 3, 4, 5, 6, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 7, 26, 27, 28, 29, 30,
                                     31, 32, 255 };   /* 26..31: payment card types */

static struct { unsigned long asks, typed, dfu, agent_gone, dfu_asked, chunks, submits;
                unsigned long pairs, secure_ok, secure_rejected, replays, forged, downgrades, plain17;
                unsigned long stale_pair, poll17_after_pair, poll_after_pair, flow_steps, flow_refused, moved;
                unsigned long audits, np_generated, np_saved, np_kept;
                unsigned long card_asks, card_typed, card_refused, lock_races;
                unsigned long resumes, resume_takeovers; } tot;

/* ---- the host side of the encrypted link: an honest agent and an attacker ---- */
bool fuzz_link_paired(void) { return x.st == S_PAIRED; }

static void no_secret_buf(const uint8_t *b, size_t n, const char *where)
{
  for (size_t i = 0; i + 3 <= n; i++)
    if (b[i] == 'P' && b[i + 1] == 'W' && b[i + 2] == '-') { (void)where; fuzz_fail("secret marker in a SECURE answer"); }
}

static struct {
  uint8_t d[ECC_P256_LEN], pub[ECC_P256_PUB], dev_pub[ECC_P256_PUB];
  bool have_dev, paired;              /* the honest agent's view */
  uint8_t k_hd[32], k_dh[32];
  uint32_t tx, last_rsp_ctr, req_ctr;
  uint32_t accepted;                  /* highest counter the device answered with status 0 */
  int expect_reject;                  /* the next 0xB1 answer must be an error (replay / forged) */
  uint8_t expect_inner;               /* 0: any; 1: the inner answer must be "unknown command" */
  bool unauth_teardown;               /* an attacker frame ended the session */
  bool pk_known;                      /* v5: the honest agent stored its pair key */
  uint8_t pk[32];
  uint8_t resume_nonce[16];
  uint8_t resume_st;                  /* status of the last PAIR_RESUME answer (0xFF none) */
  uint8_t req_seq;                    /* seq of the last SECURE frame sent; expectations apply to it only */
} hs;

static uint8_t last_poll_status;          /* status of the last plain POLL answer */

static const uint8_t devhub_login[] = { 1, 0, 0, 16, 'd','e','v','h','u','b','.','l','o','c','a','l','h','o','s','t',
                                        0, 2, 1, 3 };

static void check_secure_answer(const uint8_t *dec, uint16_t plen)
{
  uint8_t st = dec[4];
  if (dec[1] != hs.req_seq) return;                     /* a late answer to an earlier frame */
  if (hs.expect_reject) {
    hs.expect_reject = 0;
    if (st == LINK_OK) fuzz_fail("a replayed or forged SECURE frame was accepted");
    tot.secure_rejected++;
    return;
  }
  if (st != LINK_OK || !hs.paired) return;
  if (hs.req_ctr > hs.accepted) hs.accepted = hs.req_ctr;
  /* data = counter LE | ciphertext of [status][data] | tag */
  const uint8_t *d = dec + 5;
  uint16_t dl = (uint16_t)(plen - 1u);
  if (dl < 4u + 1u + 16u) fuzz_fail("SECURE answer too short");
  uint32_t c = (uint32_t)d[0] | ((uint32_t)d[1] << 8) | ((uint32_t)d[2] << 16) | ((uint32_t)d[3] << 24);
  if (c <= hs.last_rsp_ctr) fuzz_fail("device->host counter did not increase");
  hs.last_rsp_ctr = c;
  uint8_t nonce[12], aad[6] = { 0xB1, dec[1], 0, 0, 0, 0 }, plain[300];
  aad[2] = (uint8_t)hs.req_ctr; aad[3] = (uint8_t)(hs.req_ctr >> 8);
  aad[4] = (uint8_t)(hs.req_ctr >> 16); aad[5] = (uint8_t)(hs.req_ctr >> 24);
  nonce_of(1u, c, nonce);
  uint16_t n = (uint16_t)(dl - 4u - 16u);
  if (!crypto_gcm_decrypt(hs.k_dh, nonce, aad, sizeof(aad), d + 4, plain, n, d + 4 + n))
    fuzz_fail("SECURE answer does not authenticate (key, nonce or AAD with the request counter)");
  no_secret_buf(plain, n, "SECURE answer (decrypted)");
  if (hs.expect_inner == 1u && plain[0] != LINK_ERR_UNKNOWN) fuzz_fail("PAIR_* or SECURE accepted inside SECURE");
  hs.expect_inner = 0;
  if (plain[0] == LINK_OK && n >= 4u) {
    /* inner POLL answer of an allowed fill: remember its id like for plain answers */
  }
  tot.secure_ok++;
}

void fuzz_on_device_output(const uint8_t *buf, size_t len)
{
  /* decode responses; remember the fill id of an allowed FILL_BEGIN (POLL) */
  static uint8_t dec[1024];
  size_t s = 0;
  for (size_t i = 0; i < len; i++) {
    if (buf[i] != 0u) continue;
    size_t n = cobs_decode(buf + s, i - s, dec);
    const uint8_t *raw = buf + s;
    size_t raw_n = i - s;
    s = i + 1;
    if (n == (size_t)-1 || n < 7u) {
      fuzz_no_secret(raw, raw_n, "a link answer that is not a frame");
      continue;
    }
    uint16_t plen = (uint16_t)(dec[2] | (dec[3] << 8));
    if ((size_t)plen + 6u != n) fuzz_fail("device sent a frame with a wrong length");
    if (crc16_ccitt(dec, n - 2u) != (uint16_t)(dec[n - 2u] | (dec[n - 1u] << 8))) fuzz_fail("device CRC");
    if (getenv("FUZZ_DEBUG")) fprintf(stderr, "  device: rsp %02X seq %u status %u len %u data %02X %02X\n", dec[0], dec[1], dec[4], plen, plen > 1u ? dec[5] : 0u, plen > 2u ? dec[6] : 0u);
    fuzz_no_card_number(dec, n, "a link answer");             /* the card number never leaves */
    /* No "PW-" marker in an answer. Random fields are left out: they hold the three bytes by chance now and then
     * (a device public key, a resume nonce, SECURE ciphertext; the SECURE plaintext: check_secure_answer). */
    size_t scan = n;
    if (dec[0] == (LINK_CMD_SECURE | 0x80u)) scan = 9u;                                  /* rsp seq len status ctr */
    if (dec[4] == LINK_OK && (dec[0] == (LINK_CMD_PAIR_COMMIT | 0x80u) || dec[0] == (LINK_CMD_PAIR_RESUME | 0x80u)))
      scan = 5u;
    fuzz_no_secret(dec, scan < n ? scan : n, "a link answer");
    if (dec[0] == (LINK_CMD_POLL | 0x80u) && dec[4] == LINK_OK && plen >= 4u) fm.last_fill_id = dec[5];
    if (dec[0] == (LINK_CMD_PAIR_COMMIT | 0x80u) && dec[4] == LINK_OK && plen == 1u + ECC_P256_PUB) {
      memcpy(hs.dev_pub, dec + 5, ECC_P256_PUB);
      hs.have_dev = true;
    }
    if (dec[0] == (LINK_CMD_SECURE | 0x80u)) check_secure_answer(dec, plen);
    if (dec[0] == (LINK_CMD_PAIR_RESUME | 0x80u)) {
      hs.resume_st = dec[4];
      if (dec[4] == LINK_OK) {
        if (plen != 1u + 16u) fuzz_fail("PAIR_RESUME answer is not 16 bytes of nonce");
        memcpy(hs.resume_nonce, dec + 5, 16);
      }
    }
    if (dec[0] == (LINK_CMD_POLL | 0x80u)) last_poll_status = dec[4];
    /* flow grant: a FILL_STEP accepted sets the page's fields; a refused one ends the grant */
    if (dec[0] == (LINK_CMD_FILL_STEP | 0x80u)) {
      if (dec[4] == LINK_OK) fm.flow_mask = fm.step_sent_mask;
      else if (dec[4] == LINK_ERR_DENIED) { fm.flow_mask = 0; fm.flow_refused++; }
    }
    /* in a flow, FILL_FIELD may only start a field of the current page */
    if (dec[0] == (LINK_CMD_FILL_FIELD | 0x80u) && (dec[4] == LINK_OK || dec[4] == LINK_PENDING) && fm.flow_max &&
        fm.field_sent != 0xFFu && !(fm.flow_mask & (1uL << (fm.field_sent & 31u))))
      fuzz_fail("a field outside the announced flow step was accepted");
    /* once a computer was paired since boot, plain FILL / vault / SET_TIME requests
     * get 17 — also after the session ended (lock, re-plug, DTR drop, attacker frames) */
    uint8_t rq = (uint8_t)(dec[0] & 0x7Fu);
    bool guarded_cmd = rq == LINK_CMD_SET_TIME || (rq >= LINK_CMD_SESSION && rq <= LINK_CMD_RESTORE_WRITE) ||
                       (rq >= LINK_CMD_FILL_BEGIN && rq <= LINK_CMD_FILL_STEP && rq != LINK_CMD_SETTINGS_GET);
    if (link_secure_required() && dec[0] != 0xFFu && guarded_cmd) {
      if (dec[4] != LINK_ERR_NOT_PAIRED) {
        if (rq == LINK_CMD_FILL_BEGIN && hs.unauth_teardown) fuzz_fail("downgrade: plain FILL_BEGIN accepted after an attacker ended the session");
        fuzz_fail("a plain FILL / vault / SET_TIME request was executed after pairing");
      }
      tot.plain17++;
    }
    /* FILL_FIELD answered at once with typed = 0: the value is empty on the device, the field
     * counts as done without a key (sent once per field; POLL repeats are not counted) */
    if (dec[0] == (LINK_CMD_FILL_FIELD | 0x80u) && dec[4] == LINK_OK && plen >= 3u && dec[5] == 0u) fm.fields_done++;
  }
}

static void push(const uint8_t *b, size_t n)
{
  if (fm.rx_len + n > FUZZ_RX_MAX) return;
  memcpy(fm.rx + fm.rx_len, b, n);
  fm.rx_len += n;
}

static void send_frame(uint8_t cmd, uint8_t seq, const uint8_t *payload, size_t plen)
{
  static uint8_t fr[1024], enc[1100];
  if (plen > 600u) plen = 600u;
  fr[0] = cmd;
  fr[1] = seq;
  fr[2] = (uint8_t)plen;
  fr[3] = (uint8_t)(plen >> 8);
  memcpy(fr + 4, payload, plen);
  uint16_t c = crc16_ccitt(fr, 4u + plen);
  fr[4 + plen] = (uint8_t)c;
  fr[5 + plen] = (uint8_t)(c >> 8);
  size_t e = cobs_encode(fr, 6u + plen, enc);
  enc[e++] = 0;
  if (cmd == LINK_CMD_FILL_FIELD && plen >= 2u) fm.field_sent = payload[1];
  if (cmd == LINK_CMD_FILL_STEP && plen >= 4u && 4u + payload[1] <= plen) {
    size_t at = 2u + payload[1];
    uint8_t n = at + 1u < plen ? payload[at + 1u] : 0u;
    fm.step_sent_mask = 0;
    for (uint8_t k = 0; k < n && at + 2u + k < plen; k++) fm.step_sent_mask |= 1uL << (payload[at + 2u + k] & 31u);
  }
  /* note what the harness asked for, for the oracle */
  if (cmd == LINK_CMD_FILL_BEGIN && plen >= 1u) fm.pending_kind = payload[0];
  if (cmd == LINK_CMD_FILL_BEGIN && plen >= 4u && 4u + payload[3] <= plen) {
    size_t dl = payload[3];
    fm.pending_domain_len = dl < sizeof(fm.pending_domain) ? dl : 0;
    memcpy(fm.pending_domain, payload + 4, fm.pending_domain_len);
    size_t i = 4u + dl;
    uint8_t cnt = 0;
    if (i < plen) {
      i += 1u + payload[i];
      if (i < plen) {
        uint8_t n = payload[i++];
        for (uint8_t k = 0; k < n && i + k < plen; k++) cnt += payload[i + k] != 0u;
      }
    }
    fm.pending_fields = cnt;
  }
  push(enc, e);
}

static void reset_all(void)
{
  memset(&f, 0, sizeof(f));
  memset(&x, 0, sizeof(x));
  ever_paired = false;
  refusal_poll_due = false;
  memset(&hs, 0, sizeof(hs));
  rx_len = 0;
  rx_overflow = false;
  dfu_at_ms = 0;
  memset(&stats, 0, sizeof(stats));
  memset(&fm, 0, sizeof(fm));
  fuzz_vault_reset();
#if INKVAULT_NEW_PASSWORD
  memset(&np, 0, sizeof(np));
#endif
  fm.unlocked = true;
  fm.usb_configured = true;
  fm.port_open = true;
  fm.now_ms = 1000;
}

static void run(void)
{
  fm.now_ms++;      /* each pass a millisecond later: link housekeeping runs once per millisecond */
  link_poll();
  fm.rx_len = fm.rx_pos = 0;
}

/* Send one SECURE frame: inner [cmd][payload] under counter c (valid tag unless forge). */
static void send_secure(uint8_t *seq, uint32_t c, uint8_t icmd, const uint8_t *ip, size_t il, bool forge)
{
  uint8_t plain[260], fr[300], nonce[12];
  if (il > 200u) il = 200u;
  plain[0] = icmd;
  memcpy(plain + 1, ip, il);
  fr[0] = (uint8_t)c; fr[1] = (uint8_t)(c >> 8); fr[2] = (uint8_t)(c >> 16); fr[3] = (uint8_t)(c >> 24);
  uint8_t s8 = ++*seq, aad[2] = { LINK_CMD_SECURE, s8 };
  nonce_of(0u, c, nonce);
  crypto_gcm_encrypt(hs.k_hd, nonce, aad, sizeof(aad), plain, fr + 4, 1u + il, fr + 5 + il);
  if (forge) fr[5 + il] ^= 0x5Au;                        /* wrong tag (or no key at all) */
  hs.req_ctr = c;
  hs.req_seq = s8;
  if (getenv("FUZZ_DEBUG"))
    fprintf(stderr, "  host: SECURE seq %u ctr %lu inner %02X forge %d expect_reject %d (device rx %lu, paired %d)\n", s8,
            (unsigned long)c, icmd, forge, hs.expect_reject, (unsigned long)x.rx_ctr, x.st == S_PAIRED);
  send_frame(LINK_CMD_SECURE, s8, fr, 4u + 1u + il + 16u);
}

static void host_keys(void)
{
  uint8_t secret[32], okm[64], salt[2 * ECC_P256_PUB];
  ecc_p256_ecdh(hs.d, hs.dev_pub, secret);
  memcpy(salt, hs.pub, ECC_P256_PUB);
  memcpy(salt + ECC_P256_PUB, hs.dev_pub, ECC_P256_PUB);
  hkdf64(salt, sizeof(salt), secret, okm);
  memcpy(hs.k_hd, okm, 32);
  memcpy(hs.k_dh, okm + 32, 32);
  hkdf(salt, sizeof(salt), secret, "InkVault pair key v5", hs.pk, 32);   /* kept by the agent (v5) */
  hs.pk_known = true;
}

/* v5 PAIR_RESUME: who 0 = the honest agent (its stored key), 1 = attacker with a random id,
 * 2 = attacker replaying the honest agent's id (sent in plain) without the key. */
static void resume_op(rd_t *r, uint8_t who, uint8_t *seq)
{
  uint8_t p[24], kh[32], kd[32];
  if (who == 0u && hs.pk_known && x.st == S_PAIRED && (next(r) & 1u)) {
    fm.port_open = false;                                 /* the app reconnects: the session ends */
    run();
    fm.port_open = true;
    run();
    if (x.st == S_PAIRED) fuzz_fail("closing the port did not end the session");
    hs.paired = false;
  }
  bool was = x.st == S_PAIRED, was_proven = was && x.proven;
  memcpy(kh, x.k_hd, 32);
  memcpy(kd, x.k_dh, 32);
  for (int k = 0; k < 24; k++) p[k] = next(r);
  if (who != 1u) {
    if (!hs.pk_known) return;
    link_pairs_id(hs.pk, p);
  }
  hs.resume_st = 0xFFu;
  send_frame(LINK_CMD_PAIR_RESUME, ++*seq, p, sizeof(p));
  run();
  if (hs.resume_st == 0xFFu) return;                       /* no answer (port closed, overflow, ...) */
  if (was_proven && (x.st != S_PAIRED || memcmp(kh, x.k_hd, 32) != 0 || memcmp(kd, x.k_dh, 32) != 0))
    fuzz_fail("PAIR_RESUME replaced or ended a session already in use");
  if (was_proven && hs.resume_st != LINK_ERR_BUSY && fm.unlocked) fuzz_fail("PAIR_RESUME over a used session not busy");
  if (hs.resume_st == LINK_OK && !fm.unlocked) fuzz_fail("PAIR_RESUME accepted while locked");
  if (who == 1u && hs.resume_st == LINK_OK) fuzz_fail("PAIR_RESUME with an unknown computer id opened a session");
  if (hs.resume_st != LINK_OK) return;
  if (x.proven) fuzz_fail("a resumed session counts as used before its first authentic frame");
  if (who == 0u) {
    uint8_t salt[32], okm[64];
    memcpy(salt, p + 8, 16);
    memcpy(salt + 16, hs.resume_nonce, 16);
    hkdf(salt, sizeof(salt), hs.pk, "InkVault link v5 resume", okm, 64);
    if (memcmp(okm, x.k_hd, 32) != 0 || memcmp(okm + 32, x.k_dh, 32) != 0)
      fuzz_fail("host and device derived different resume keys");
    memcpy(hs.k_hd, okm, 32);
    memcpy(hs.k_dh, okm + 32, 32);
    hs.paired = true;
    hs.tx = hs.accepted = hs.last_rsp_ctr = 0;
    hs.unauth_teardown = false;
    tot.resumes++;
  } else {
    hs.paired = false;                                    /* an unused session was taken over: by design */
    tot.resume_takeovers++;
  }
}

/* Encrypted-link operations: v selects pairing, encrypted commands, or an attacker's frame. */
static void pair_start(uint8_t *seq, uint8_t k)
{
  memset(hs.d, 0, sizeof(hs.d));
  hs.d[0] = k; hs.d[31] = 0xB7;
  fake_pub_of(hs.d, hs.pub);
  uint8_t h[32];
  sha_tagged("IV-COMMIT", hs.pub, ECC_P256_PUB, NULL, 0, h);
  hs.have_dev = false;
  send_frame(LINK_CMD_PAIR_COMMIT, ++*seq, h, 32);
  run();
  if (!hs.have_dev) return;
  send_frame(LINK_CMD_PAIR_REVEAL, ++*seq, hs.pub, ECC_P256_PUB);
  run();
}

static void secure_op(rd_t *r, uint8_t v, uint8_t *seq)
{
  uint8_t b = next(r);
  if (v == 13u) {                                         /* LOCK and FILL_CONTINUE in one USB read */
    if (!fm.unlocked || !fm.usb_configured || f.st != F_IDLE || fm.pair_pending || fm.dfu_pending || fm.np_shown ||
        fuzz_link_paired())
      return;
    send_frame(LINK_CMD_FILL_BEGIN, ++*seq, devhub_login, sizeof(devhub_login));
    run();
    if (!fm.ask_open) return;
    fm.choice = (uint8_t)(b % 2u);                        /* sometimes the crafted entry (control bytes) */
    fm.answer = 1;
    run();
    static const uint8_t none[1];
    send_frame(LINK_CMD_POLL, ++*seq, none, 0);
    run();
    uint8_t fp[3] = { fm.last_fill_id, 1, 0 };            /* the password: guarded, first chunk */
    send_frame(LINK_CMD_FILL_FIELD, ++*seq, fp, 3);
    run();
    fm.kbd_busy = false;
    run();
    /* the host locks and asks for the next chunk in the same read: nothing may be typed after the lock */
    send_frame(LINK_CMD_LOCK, ++*seq, none, 0);
    uint8_t cp[3] = { fm.last_fill_id, 1, 1 };
    send_frame(LINK_CMD_FILL_CONTINUE, ++*seq, cp, 3);
    run();                                                /* usb_kbd_type fails "typing while the vault is locked" */
    run();                                                /* the fill ends on the locked vault */
    tot.lock_races++;
    fm.unlocked = true;                                   /* the owner unlocks again */
    run();
    return;
  }
  if (v == 12u) {                                         /* payment card: an honest card fill + hostile variants */
    if (!fm.unlocked || !fm.usb_configured || f.st != F_IDLE || fm.pair_pending || fm.dfu_pending || fm.np_shown ||
        fuzz_link_paired())
      return;
    uint8_t pl[96];
    size_t n = 0;
    static const char *const shops[] = { "eshop.localhost", "northwind-bank-login.localhost",
                                         "checkout.payments.northwind-outdoor-supply.localhost",
                                         "a-very-long-shop-label-without-dots-that-cannot-wrap.example.localhost" };
    const char *shop = shops[b % 4u];
    uint8_t risk = (b & 0x10u) ? 2u : 0u;                 /* the agent's look-alike signal */
    bool flow = (b & 0x20u) != 0u;                        /* hostile: card under a flow grant */
    pl[n++] = 5; pl[n++] = risk; pl[n++] = 0;
    pl[n++] = (uint8_t)strlen(shop); memcpy(pl + n, shop, strlen(shop)); n += strlen(shop);
    pl[n++] = 0;
    pl[n++] = 3; pl[n++] = 27; pl[n++] = 28; pl[n++] = 26;   /* number, MM/YY, holder */
    if (flow) { pl[n++] = 1; pl[n++] = 3; pl[n++] = 120; }
    send_frame(LINK_CMD_FILL_BEGIN, ++*seq, pl, n);
    run();
    if (flow && fm.ask_open) fuzz_fail("card request accepted with flow-grant bytes");
    if (risk == 2u && fm.ask_open) fuzz_fail("card request shown although the agent flagged the page high risk");
    if (!fm.ask_open) { tot.card_refused++; return; }
    tot.card_asks++;
    fm.answer = (b & 0x40u) ? -1 : 1;                     /* the owner allows or refuses */
    run();
    static const uint8_t none[1];
    send_frame(LINK_CMD_POLL, ++*seq, none, 0);
    run();
    for (uint8_t idx = 0; idx < 3u; idx++) {
      uint8_t fp[3] = { fm.last_fill_id, idx, 0 };
      send_frame(LINK_CMD_FILL_FIELD, ++*seq, fp, 3);
      run();
      for (uint8_t ch = 1; ch < 12u; ch++) {
        fm.kbd_busy = false;
        run();
        uint8_t cp[3] = { fm.last_fill_id, idx, ch };
        send_frame(LINK_CMD_FILL_CONTINUE, ++*seq, cp, 3);
        run();
      }
      fm.kbd_busy = false;
      run();
    }
    tot.card_typed += fm.typed;
    uint8_t ep[1] = { fm.last_fill_id };
    send_frame(LINK_CMD_FILL_END, ++*seq, ep, 1);
    run();
    /* a second card fill must ask again: no reuse of the approval */
    send_frame(LINK_CMD_FILL_BEGIN, ++*seq, pl, n);
    run();
    if (fm.approved) fuzz_fail("a second card request typed on the first approval");
    if (fm.ask_open) { fm.answer = -1; run(); }
    return;
  }
  if (v == 11u) {                                         /* change password, the owner answers NEW PASSWORD */
    if (!fm.unlocked || !fm.usb_configured || f.st != F_IDLE || fm.pair_pending || fm.dfu_pending || fm.np_shown ||
        fuzz_link_paired())
      return;
    for (uint8_t round = 0; round < 2u; round++) {
      static const uint8_t change[] = { 3, 0, 0, 16, 'd','e','v','h','u','b','.','l','o','c','a','l','h','o','s','t',
                                        0, 3, 4, 5, 5 };   /* current, new, repeat */
      send_frame(LINK_CMD_FILL_BEGIN, ++*seq, change, sizeof(change));
      run();
      if (!fm.ask_open) return;
      fm.answer = 1;
      run();
      static const uint8_t none[1];
      send_frame(LINK_CMD_POLL, ++*seq, none, 0);
      run();
      for (uint8_t idx = 0; idx < 3u; idx++) {
        uint8_t fp[3] = { fm.last_fill_id, idx, 0 };
        send_frame(LINK_CMD_FILL_FIELD, ++*seq, fp, 3);
        run();
        for (uint8_t ch = 1; ch < 16u; ch++) {
          fm.kbd_busy = false;
          run();
          uint8_t cp[3] = { fm.last_fill_id, idx, ch };
          send_frame(LINK_CMD_FILL_CONTINUE, ++*seq, cp, 3);
          run();
        }
        fm.kbd_busy = false;
        run();
      }
      uint8_t ep[1] = { fm.last_fill_id };
      send_frame(LINK_CMD_FILL_END, ++*seq, ep, 1);
      run();
      if (!fm.np_shown) return;
      uint8_t c = next(r);
      fm.np_answer = (c % 3u == 0u) ? -2 : ((c & 1u) ? 1 : -1);   /* yes / no / screen gone (locked) */
      run();
      if (fm.np_answer == 0 && c % 3u != 0u && fm.np_shown) fuzz_fail("NEW PASSWORD answer not taken");
    }
    return;
  }
  if (v == 10u) {                                         /* an honest flow grant + hostile steps */
    if (!fm.unlocked || !fm.usb_configured || f.st != F_IDLE || fm.pair_pending || fm.dfu_pending) return;
    uint8_t pl[64];
    size_t n = sizeof(devhub_login);
    memcpy(pl, devhub_login, n);                          /* login, devhub.localhost, user + password */
    pl[n++] = 1; pl[n++] = (uint8_t)(1u + b % 3u); pl[n++] = 120;
    if (fuzz_link_paired() && hs.paired) {
      hs.expect_reject = 0;
      hs.expect_inner = 0;
      hs.tx++; send_secure(seq, hs.tx, LINK_CMD_FILL_BEGIN, pl, n, false);
    } else {
      send_frame(LINK_CMD_FILL_BEGIN, ++*seq, pl, n);
    }
    run();
    if (!fm.ask_open) return;
    fm.answer = 1;                                        /* the owner holds B4 once for the flow */
    run();
    static const uint8_t none[1];
    send_frame(LINK_CMD_POLL, ++*seq, none, 0);
    run();
    for (uint8_t k = 0; k < 4u; k++) {
      uint8_t c = next(r), sp[140], sn = 0;
      const char *dom = "devhub.localhost";
      if ((c & 7u) == 1u) dom = "devhub-login.localhost";               /* sign-in moved */
      sp[sn++] = fm.last_fill_id;
      sp[sn++] = (uint8_t)strlen(dom);
      memcpy(sp + sn, dom, strlen(dom));
      sn += strlen(dom);
      sp[sn++] = (c & 7u) == 2u ? 4u : 1u;                               /* not a sign-in step */
      uint8_t idx = (uint8_t)(k & 1u);
      if ((c & 7u) == 3u) idx = 0;                                      /* asked again */
      sp[sn++] = 1;
      sp[sn++] = idx;
      if ((c & 7u) == 4u) fm.now_ms += 130000u;                         /* past the TTL */
      send_frame(LINK_CMD_FILL_STEP, ++*seq, sp, sn);
      run();
      uint8_t fp[3] = { fm.last_fill_id, (c & 7u) == 5u ? (uint8_t)(idx ^ 1u) : idx, 0 };   /* outside the step */
      send_frame(LINK_CMD_FILL_FIELD, ++*seq, fp, 3);
      run();
      for (uint8_t ch = 1; ch < 12u; ch++) {              /* guarded chunks */
        fm.kbd_busy = false;
        run();
        uint8_t cp[3] = { fm.last_fill_id, fp[1], ch };
        send_frame(LINK_CMD_FILL_CONTINUE, ++*seq, cp, 3);
        run();
      }
      fm.kbd_busy = false;
      run();
      if ((c & 0x80u) && f.st != F_IDLE) {                /* submit Enter once per page */
        uint8_t ep[3] = { fm.last_fill_id, 0xFFu, 2u };
        send_frame(LINK_CMD_FILL_FIELD, ++*seq, ep, 3);
        run();
        fm.kbd_busy = false;
        run();
      }
      if (f.st == F_IDLE) break;
    }
    return;
  }
  if (v == 8u || v == 9u) {
    /* an honest agent pairs only when no fill runs (a running fill owns POLL) and no other request waits */
    if (!fm.unlocked || !fm.usb_configured || !fm.port_open || x.st != S_NONE || f.st != F_IDLE || fm.dfu_pending)
      return;
    if (v == 9u) {
      /* the honest agent learns the owner's decision from a plain POLL */
      pair_start(seq, b);
      if (!fm.pair_pending) return;
      fm.pair_go = true;
      fm.vault_outcome = 0u;
      fm.pair_pending = false;
      run();
      last_poll_status = 0xEE;
      static const uint8_t none[1];
      send_frame(LINK_CMD_POLL, ++*seq, none, 0);
      run();
      tot.poll_after_pair++;
      if (x.st == S_PAIRED && last_poll_status != LINK_OK)
        fuzz_fail("the honest agent's POLL after the owner's B4 did not answer OK");
      return;
    }
    /* an approval given after its pairing ended must not pair a later key */
    pair_start(seq, b);                                   /* the honest agent asks ... */
    if (!fm.pair_pending) return;
    fm.port_open = false;                                 /* ... and dies (port closed: session wiped) */
    run();
    if (fm.pair_pending) {                                /* the owner holds B4 if the screen is still shown */
      fm.pair_go = true;
      fm.vault_outcome = 0u;
      fm.pair_pending = false;
    }
    run();
    fm.port_open = true;
    run();
    pair_start(seq, (uint8_t)(b ^ 0x55u));                /* another key, nobody compared its code */
    run();                                                /* one more main-loop pass: link_secure_poll */
    if (x.st == S_PAIRED) fuzz_fail("an approval given after its pairing ended paired a later, uncompared key");
    else if (!fm.pair_pending) return;
    fm.pair_pending = false;
    fm.pair_go = false;
    return;
  }
  switch (v % 8u) {
    case 0: case 1: {                                     /* the honest agent pairs (owner may refuse) */
      memset(hs.d, 0, sizeof(hs.d));
      hs.d[0] = b; hs.d[1] = next(r); hs.d[31] = 0xA1;
      fake_pub_of(hs.d, hs.pub);
      uint8_t h[32];
      sha_tagged("IV-COMMIT", hs.pub, ECC_P256_PUB, NULL, 0, h);
      hs.have_dev = false;
      bool was_paired = x.st == S_PAIRED;
      send_frame(LINK_CMD_PAIR_COMMIT, ++*seq, h, (b & 0x40u) ? 31u : 32u);
      run();
      if (!hs.have_dev) break;
      if (was_paired) hs.paired = false;                  /* our own new pairing ends the old session */
      uint8_t rev[ECC_P256_PUB];
      memcpy(rev, hs.pub, sizeof(rev));
      if ((b & 0x30u) == 0x30u) rev[10] ^= 1u;            /* reveal a different key: must fail */
      send_frame(LINK_CMD_PAIR_REVEAL, ++*seq, rev, sizeof(rev));
      run();
      if (fm.pair_pending) {
        if ((b & 0x30u) == 0x30u) fuzz_fail("PAIR_REVEAL with a key other than the committed one was accepted");
        fm.pair_go = (b & 0x08u) == 0u;                    /* the owner holds B4 (or denies) */
        fm.vault_outcome = fm.pair_go ? 0u : 4u;
        fm.pair_pending = false;
        run();
        if (fm.pair_go) fuzz_fail("pairing approval was not taken");
        if (x.st == S_PAIRED) {
          host_keys();
          if (memcmp(hs.k_hd, x.k_hd, 32) != 0 || memcmp(hs.k_dh, x.k_dh, 32) != 0)
            fuzz_fail("host and device derived different session keys");
          static const uint8_t zero[32];
          if (memcmp(x.d, zero, 32) != 0) fuzz_fail("device private key not wiped after pairing");
          hs.paired = true;
          hs.tx = 0;
          hs.accepted = 0;
          hs.last_rsp_ctr = 0;
          hs.unauth_teardown = false;
        }
      }
      break;
    }
    case 2: case 3: case 4: {                             /* the paired agent sends an encrypted command */
      if (!hs.paired) { hs.expect_reject = x.st != S_PAIRED; send_secure(seq, 1, LINK_CMD_PING, &b, 1, false); break; }
      uint8_t pick = next(r), ip[64];
      size_t il = 0;
      uint8_t icmd;
      hs.expect_inner = 0;                                /* an earlier expectation whose answer never came */
      switch (pick % 9u) {
        case 0: icmd = LINK_CMD_FILL_BEGIN; memcpy(ip, devhub_login, sizeof(devhub_login)); il = sizeof(devhub_login); break;
        case 1: icmd = LINK_CMD_POLL; break;
        case 2: icmd = LINK_CMD_FILL_FIELD; ip[0] = fm.last_fill_id; ip[1] = next(r) % 2u; ip[2] = 0; il = 3; break;
        case 3: icmd = LINK_CMD_FILL_CONTINUE; ip[0] = fm.last_fill_id; ip[1] = 1; ip[2] = next(r) % 8u; il = 3; break;
        case 4: icmd = LINK_CMD_GET_INFO; break;
        case 5: icmd = LINK_CMD_PAIR_COMMIT; memset(ip, 7, 32); il = 32; hs.expect_inner = 1; break;
        case 6: icmd = LINK_CMD_SECURE; memset(ip, 1, 30); il = 30; hs.expect_inner = 1; break;
        case 7: icmd = LINK_CMD_FILL_END; ip[0] = fm.last_fill_id; il = 1; break;
        default: icmd = next(r); il = next(r) % 40u; for (size_t k = 0; k < il; k++) ip[k] = next(r); break;
      }
      uint8_t how = next(r) % 8u;
      if (how == 0u && hs.accepted > 0u) {                /* replay of a counter the device accepted */
        hs.expect_reject = 1;
        tot.replays++;
        hs.expect_inner = 0;
        send_secure(seq, hs.accepted - (next(r) % hs.accepted), icmd, ip, il, false);
      } else if (how == 1u) {                             /* tampered tag */
        hs.expect_reject = 1;
        hs.expect_inner = 0;
        send_secure(seq, hs.tx + 1u, icmd, ip, il, true);
      } else {
        hs.expect_reject = 0;
        hs.tx += 1u + (how == 2u ? next(r) % 5u : 0u);     /* gaps are allowed */
        send_secure(seq, hs.tx, icmd, ip, il, false);
      }
      run();
      if (icmd == LINK_CMD_FILL_FIELD || icmd == LINK_CMD_FILL_CONTINUE) { fm.kbd_busy = false; run(); }
      break;
    }
    case 5: {                                             /* attacker without keys: forged max counter */
      bool was = x.st == S_PAIRED;
      uint8_t fr[40];
      fr[0] = fr[1] = fr[2] = fr[3] = 0xFF;
      for (int k = 4; k < 40; k++) fr[k] = next(r);
      hs.expect_reject = 1;
      tot.forged++;
      hs.req_seq = ++*seq;
      send_frame(LINK_CMD_SECURE, hs.req_seq, fr, sizeof(fr));
      run();
      if (was && x.st != S_PAIRED && fm.usb_configured && fm.unlocked && fm.port_open)
        fuzz_fail("a forged SECURE frame (counter FF FF FF FF) ended the paired session");
      if (was && x.st != S_PAIRED) { hs.unauth_teardown = true; hs.paired = false; }
      break;
    }
    case 6: {                                             /* attacker: plain PAIR_COMMIT while paired */
      bool was = x.st == S_PAIRED, was_proven = was && x.proven;
      uint8_t h[32];
      for (int k = 0; k < 32; k++) h[k] = next(r);
      bool had = hs.have_dev;
      send_frame(LINK_CMD_PAIR_COMMIT, ++*seq, h, sizeof(h));
      run();
      hs.have_dev = had;
      if (was_proven && x.st != S_PAIRED && fm.usb_configured && fm.unlocked && fm.port_open)
        fuzz_fail("a plain PAIR_COMMIT ended the paired session");
      if (was && x.st != S_PAIRED) { hs.unauth_teardown = true; hs.paired = false; }
      break;
    }
    default:
      if (v == 15u) {                                     /* v5: resume (honest agent or attacker) */
        if (b % 3u == 0u && !hs.pk_known) secure_op(r, 0u, seq);   /* pair first (the owner may refuse) */
        resume_op(r, (uint8_t)(b % 3u), seq);
        break;
      }
      send_frame(LINK_CMD_FILL_BEGIN, ++*seq, devhub_login, sizeof(devhub_login));   /* attacker: plain FILL_BEGIN */
      run();
      break;
  }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  reset_all();
  rd_t r = { data, size, 0 };
  uint8_t seq = 0, pl[700];
  int ops = 0;
  while (r.i < r.n && ops++ < 200) {
    static const uint8_t opmap[12] = { 0, 0, 0, 1, 2, 3, 4, 4, 4, 5, 6, 7 };   /* weights */
    uint8_t ob = next(&r);
    if (ob >= 0xF0u) {                                     /* pairing and SECURE frames */
      secure_op(&r, (uint8_t)(ob & 0x0Fu), &seq);
      run();
      continue;
    }
    uint8_t op = opmap[ob % 12u];
    size_t n = 0;
    switch (op) {
      case 0: {                                           /* structured FILL_BEGIN */
        uint8_t km = next(&r);
        pl[n++] = (km & 0x80u) ? (uint8_t)(km % 6u) : (uint8_t)(1u + km % 2u);   /* mostly login / totp */
        pl[n++] = next(&r) % 4u;
        pl[n++] = next(&r) % 4u;
        uint8_t di = next(&r) % (sizeof(domains) / sizeof(domains[0]) + 1u);
        if (di < sizeof(domains) / sizeof(domains[0])) {
          size_t dl = strlen(domains[di]);
          pl[n++] = (uint8_t)dl;
          memcpy(pl + n, domains[di], dl);
          n += dl;
        } else {
          uint8_t dl = next(&r) % 130u;
          pl[n++] = dl;
          for (uint8_t k = 0; k < dl; k++) pl[n++] = next(&r);
        }
        uint8_t li = next(&r) % (sizeof(looks) / sizeof(looks[0]));
        size_t ll = strlen(looks[li]);
        pl[n++] = (uint8_t)ll;
        memcpy(pl + n, looks[li], ll);
        n += ll;
        uint8_t cm = next(&r);
        uint8_t cnt = (cm & 0xC0u) ? (uint8_t)(1u + cm % 5u) : (uint8_t)(cm % 19u);
        pl[n++] = cnt;
        static const uint8_t ok_types[6][6] = { { 0 }, { 1, 3, 6, 2, 4, 0 }, { 6, 6, 6, 6, 6, 0 },
                                                { 1, 4, 5, 2, 4, 0 }, { 16, 18, 19, 24, 2, 25 },
                                                { 26, 27, 28, 29, 30, 31 } };      /* 5: payment card form */
        for (uint8_t k = 0; k < cnt; k++) {
          uint8_t t = next(&r);
          pl[n++] = (t & 0x80u) || pl[0] < 1u || pl[0] > 5u ? type_pool[t % sizeof(type_pool)] : ok_types[pl[0]][t % 6u];
        }
        uint8_t fb = next(&r);
        if (fb & 0x20u) {                                 /* flow grant bytes (sometimes out of range) */
          pl[n++] = (fb & 0x40u) ? 1u : (uint8_t)(fb & 3u);
          pl[n++] = (fb & 0x80u) ? next(&r) : (uint8_t)(1u + fb % 5u);
          pl[n++] = (fb & 0x10u) ? next(&r) : 120u;
        }
        if (next(&r) % 8u == 0u) n = next(&r) % (n + 1u);   /* truncated */
        send_frame(LINK_CMD_FILL_BEGIN, ++seq, pl, n);
        break;
      }
      case 1: {                                           /* FILL_FIELD */
        uint8_t m = next(&r);
        pl[0] = (m & 1u) ? fm.last_fill_id : next(&r);
        pl[1] = next(&r) % 18u;
        pl[2] = next(&r) % 4u;
        send_frame((m & 0x18u) == 0x18u ? LINK_CMD_FILL_CONTINUE : LINK_CMD_FILL_FIELD, ++seq, pl,
                   (m & 6u) ? 3u : (size_t)(m >> 5));
        break;
      }
      case 2:                                             /* FILL_END */
        pl[0] = (next(&r) & 1u) ? fm.last_fill_id : next(&r);
        send_frame(LINK_CMD_FILL_END, ++seq, pl, 1);
        break;
      case 3:                                             /* POLL / CANCEL */
        send_frame((next(&r) & 3u) ? LINK_CMD_POLL : LINK_CMD_CANCEL, ++seq, pl, 0);
        break;
      case 4: {                                           /* time passes, the owner acts */
        fm.now_ms += (uint32_t)next(&r) * 500u;
        uint8_t a = next(&r) % 3u;
        fm.answer = (int)a - 1;
        if (fm.np_shown && a != 1u) fm.np_answer = (next(&r) % 8u == 0u) ? -2 : (a == 2u ? 1 : -1);   /* new password answer */
        if (fm.pair_pending && a != 1u) {                /* the owner answers "PAIR COMPUTER?" */
          fm.pair_go = a == 2u;
          fm.vault_outcome = a == 2u ? 0u : 4u;
          fm.pair_pending = false;
        }
        if (fm.dfu_pending && a != 1u) {                 /* the owner answers "UPDATE FIRMWARE?" */
          fm.dfu_go = a == 2u;
          fm.dfu_pending = false;
        }
        fm.choice = next(&r) % 5u;
        if (next(&r) % 4u == 0u) fm.kbd_busy = false;
        uint8_t drive = next(&r);
        if (a == 2u && (drive & 1u)) {                    /* allow, then type the fields like a host */
          run();
          send_frame(LINK_CMD_POLL, ++seq, pl, 0);
          run();
          for (uint8_t idx = 0; idx < 18u; idx++) {
            uint8_t g = next(&r);
            if (g & 0x80u) continue;
            if (fm.flow_max) {                            /* flow grant: every page is announced first */
              uint8_t sp[140], sn = 0, dsel = next(&r);
              sp[sn++] = fm.last_fill_id;
              const char *dom = (dsel & 0x0Fu) == 1u ? "northwind-bank-login.localhost" : fm.ask_domain;
              size_t dl = (dsel & 0x0Fu) == 1u ? strlen(dom) : fm.ask_domain_len;
              sp[sn++] = (uint8_t)dl;
              memcpy(sp + sn, dom, dl);
              sn += dl;
              sp[sn++] = (dsel & 0x0Fu) == 2u ? 4u : 1u;  /* sometimes an identity "step" */
              sp[sn++] = 1;
              sp[sn++] = (dsel & 0x0Fu) == 3u ? (uint8_t)(idx ^ 1u) : idx;
              send_frame(LINK_CMD_FILL_STEP, ++seq, sp, sn);
              run();
              if ((dsel & 0x0Fu) == 4u) fm.now_ms += 200000u;   /* past the TTL */
            }
            pl[0] = (g & 0x40u) ? (uint8_t)(fm.last_fill_id + 1u) : fm.last_fill_id;
            pl[1] = (g & 0x20u) ? (uint8_t)(g % 18u) : idx;
            pl[2] = g % 3u;
            send_frame(LINK_CMD_FILL_FIELD, ++seq, pl, 3);
            run();
            fm.kbd_busy = (g & 0x10u) != 0u;
            fm.now_ms += 50u;
            run();
            send_frame(LINK_CMD_POLL, ++seq, pl, 0);
            /* guarded typing: the next chunks of a secret field, like the agent (sometimes a
             * repeat, a skip ahead, the wrong field, or a pause past the 2 s timeout) */
            uint8_t field = pl[1];
            for (uint8_t ch = 1; ch < 12u; ch++) {
              uint8_t c = next(&r);
              fm.kbd_busy = false;
              run();
              uint8_t cp[3] = { fm.last_fill_id, field, ch };
              if ((c & 0x0Fu) == 1u) cp[2] = (uint8_t)(ch - 1u);          /* repeat */
              else if ((c & 0x0Fu) == 2u) cp[2] = (uint8_t)(ch + 1u);     /* skip ahead */
              else if ((c & 0x0Fu) == 3u) cp[1] = (uint8_t)(field + 1u);  /* another field */
              else if ((c & 0x0Fu) == 4u) fm.now_ms += 2500u;             /* the agent hangs */
              send_frame(LINK_CMD_FILL_CONTINUE, ++seq, cp, 3);
              run();
              send_frame(LINK_CMD_POLL, ++seq, pl, 0);
              run();
              if (c & 0x80u) break;
            }
          }
          if (next(&r) & 1u) {                                  /* the key-only submit (Enter) */
            fm.kbd_busy = false;
            run();
            pl[0] = fm.last_fill_id;
            pl[1] = 0xFFu;
            pl[2] = next(&r) % 3u;
            send_frame(LINK_CMD_FILL_FIELD, ++seq, pl, 3);
            run();
          }
        }
        break;
      }
      case 5:                                             /* lock, USB reset, agent gone, stop */
        switch (next(&r) % 5u) {
          case 0: fm.unlocked = !fm.unlocked; break;
          case 1: fm.usb_configured = !fm.usb_configured; break;
          case 2: fm.kbd_busy = !fm.kbd_busy; break;
          case 3:                                         /* the agent closes / reopens the port */
            fm.port_open = !fm.port_open;
            if (!fm.port_open && x.st == S_PAIRED) { hs.unauth_teardown = true; hs.paired = false; }
            if (!fm.port_open && fm.unlocked && fm.usb_configured) {
              run();
              if (f.st != F_IDLE) fuzz_fail("fill still active after the agent closed the port");
              fm.answer = 1;                              /* a late "allow" must not revive it */
              run();
              if (f.st != F_IDLE) fuzz_fail("fill revived after the agent closed the port");
              tot.agent_gone++;
            }
            break;
          default: fm.stop = true; break;
        }
        break;
      case 6: {                                           /* any command, any payload, valid CRC */
        static const uint8_t cmds[] = { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x10, 0x11, 0x13,
                                        0x20, 0x21, 0x22, 0x23, 0x24, 0x30, 0x31, 0x7F, 0x80, 0xA0, 0xFF };
        uint8_t c = next(&r);
        uint8_t cmd = (c & 0x80u) ? c : cmds[c % sizeof(cmds)];
        size_t len = (size_t)next(&r) | ((next(&r) & 1u) ? 256u : 0u);
        if (len > 300u) len = 300u;
        for (size_t k = 0; k < len; k++) pl[k] = next(&r);
        send_frame(cmd, ++seq, pl, len);
        break;
      }
      default: {                                          /* raw bytes on the wire */
        uint8_t mode = next(&r) % 4u;
        if (mode == 0u) {                                 /* long run of COBS code 1, then data */
          size_t k = 200u + next(&r);
          for (size_t j = 0; j < k; j++) { uint8_t one = 1; push(&one, 1); }
          uint8_t tail[3] = { 2, next(&r) | 1u, 0 };
          push(tail, 3);
        } else {
          size_t len = next(&r);
          for (size_t k = 0; k < len; k++) { uint8_t b = next(&r); push(&b, 1); }
          if (mode == 1u) { uint8_t z = 0; push(&z, 1); }
        }
        break;
      }
    }
    run();
  }
  /* the end of the session: USB reset; nothing may be typed afterwards */
  fm.usb_configured = true;
  fm.port_open = true;
  run();
  fm.usb_configured = false;
  run();
  fm.now_ms += 120000u;
  fm.answer = 1;
  run();
  if (f.st != F_IDLE) fuzz_fail("fill still active after USB reset");
  {
    static const uint8_t zero[32];
    if (x.st != S_NONE || memcmp(x.k_hd, zero, 32) != 0 || memcmp(x.k_dh, zero, 32) != 0 ||
        memcmp(x.d, zero, 32) != 0)
      fuzz_fail("session keys not wiped after USB reset");
  }
  tot.pairs += hs.paired;
  tot.asks += fm.asks;
  tot.typed += fm.typed;
  tot.dfu += fm.dfu_entered;
  tot.chunks += fm.chunks;
  tot.audits += fm.audits;
  tot.np_generated += fm.np_generated;
  tot.np_saved += fm.np_saved;
  tot.np_kept += fm.np_kept;
  tot.flow_steps += fm.flow_steps;
  tot.flow_refused += fm.flow_refused;
  tot.moved += fm.moved;
  tot.submits += fm.submits;
  tot.dfu_asked += fm.dfu_pending || fm.dfu_approved;
  return 0;
}

void fuzz_report(void)
{
  fprintf(stderr, "fuzz_link: fill requests shown %lu, fields typed %lu, secret chunks %lu, submit keys %lu, "
          "agent-gone checks %lu, DFU reboots (all owner-confirmed) %lu\n", tot.asks, tot.typed, tot.chunks,
          tot.submits, tot.agent_gone, tot.dfu);
  fprintf(stderr, "fuzz_link: encrypted link — pairings %lu, SECURE answers checked %lu, rejected %lu (replays sent %lu, forged "
          "%lu), plain FILL / vault / SET_TIME refused with 17 %lu\n", tot.pairs, tot.secure_ok, tot.secure_rejected, tot.replays,
          tot.forged, tot.plain17);
  (void)tot.downgrades;
  fprintf(stderr, "fuzz_link: encrypted link v5 — resumes by the paired agent %lu, unused sessions taken over by a "
          "keyless resume %lu\n", tot.resumes, tot.resume_takeovers);
  fprintf(stderr, "fuzz_link: encrypted link — late-approval checks and outcome POLLs after B4: %lu\n",
          tot.poll_after_pair);
  fprintf(stderr, "fuzz_link: flow grant — flow steps accepted %lu, refused (new confirmation) %lu, SIGN-IN MOVED %lu\n",
          tot.flow_steps, tot.flow_refused, tot.moved);
  fprintf(stderr, "fuzz_link: payment card — card requests shown %lu (fields typed in them %lu), refused before the screen %lu; "
          "lock races %lu\n", tot.card_asks, tot.card_typed, tot.card_refused, tot.lock_races);
  fprintf(stderr, "fuzz_link: audit records checked %lu; change password — new passwords generated %lu, saved %lu, kept old %lu\n",
          tot.audits, tot.np_generated, tot.np_saved, tot.np_kept);
}
