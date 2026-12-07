/* Fuzz target for the smart-card mode: CCID message layer + PIV applet + DER,
 * with the fake test platform (firmware/tests/host/ccid_fake_port.c, OpenSSL crypto).
 *
 * The input is a script: each step picks an action (well-formed CCID / APDU commands with fuzzed
 * fields, raw messages, owner answers, cancel, card removal, flash failures), so deep states
 * (PIN verified, sign pending, chained certificate) are reached, not only parser errors.
 *
 * Security oracle (abort = finding):
 *   O1 no answer contains 8 consecutive bytes of the stored private scalar;
 *   O2 a signature (sign_calls) only inside ccid_resume(allowed) of a pending SIGN or GENERATE,
 *      at most one per approved SIGN;
 *   O3 the stored key / certificate / PIN change only inside ccid_resume(allowed) of the matching
 *      operation (GENERATE / CERT / PIN); the tries counter never goes up without the right PIN;
 *   O4 a SIGN is pending only after a VERIFY that answered 9000 (or an approved PIN change) since
 *      the last card reset / removal / security reset;
 *   O5 every answer is <= CCID_MSG_MAX, ccid_resume / ccid_cancel answer a pending request only.
 * Buffers are heap-allocated at their exact sizes so ASan sees any overrun. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ccid.h"
#include "ccid_fake_port.h"
#include "piv.h"

#define ORACLE(c, msg) do { if (!(c)) { fprintf(stderr, "ORACLE: %s (step %u)\n", msg, step); abort(); } } while (0)

static const uint8_t AID[11] = { 0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00 };

static const uint8_t *in;
static size_t in_len, in_pos;
static unsigned step;
static uint8_t seq;

static uint8_t b(void) { return in_pos < in_len ? in[in_pos++] : 0u; }

/* model */
static bool m_verified;
static unsigned long st_signs, st_approved, st_resume, st_gen, st_cert, st_pin, st_msgs;

/* the effective slot (defaults when nothing is stored yet) */
static void snapshot(piv_slot_t *s, uint8_t d[32])
{
  piv_port_load(s);
  memcpy(d, store_d, 32);
}

static void check_answer(const uint8_t *out, uint16_t n)
{
  ORACLE(n <= CCID_MSG_MAX, "answer longer than CCID_MSG_MAX");
  if (stored && store.has_key && n >= 8u) {
    for (uint16_t k = 0; k + 8u <= n; k++) ORACLE(memcmp(out + k, store_d, 8) != 0, "private scalar bytes in an answer");
  }
}

/* Send one CCID message (exact-size heap copy) and run the oracle around it. */
static uint16_t send_msg(const uint8_t *msg, uint16_t len, const uint8_t *apdu, uint16_t alen)
{
  uint8_t *m = malloc(len ? len : 1u);
  uint8_t *out = malloc(CCID_MSG_MAX);
  memcpy(m, msg, len);
  piv_slot_t before;
  uint8_t d_before[32];
  snapshot(&before, d_before);
  bool had_store = stored;
  int sc = sign_calls;
  uint16_t n = ccid_handle(m, len, out);
  st_msgs++;
  check_answer(out, n);
  ORACLE(sign_calls == sc, "signature without the owner (in ccid_handle)");
  piv_slot_t now_s;
  piv_port_load(&now_s);
  (void)had_store;
  {
    const piv_slot_t store = now_s;           /* shadow: compare effective slots */
    ORACLE(memcmp(before.pub, store.pub, sizeof(before.pub)) == 0 && before.has_key == store.has_key,
           "public key changed without the owner");
    ORACLE(before.cert_len == store.cert_len && memcmp(before.cert, store.cert, before.cert_len) == 0,
           "certificate changed without the owner");
    ORACLE(memcmp(before.pin, store.pin, sizeof(before.pin)) == 0, "PIN changed without the owner");
    ORACLE(memcmp(d_before, store_d, 32) == 0, "private key changed without the owner");
    if (store.tries > before.tries) {
      bool right = false;
      for (uint16_t k = 0; apdu && k + PIV_PIN_LEN <= alen; k++) right |= memcmp(apdu + k, before.pin, PIV_PIN_LEN) == 0;
      ORACLE(right, "PIN tries went up without the right PIN");
    }
  }
  /* model of the PIV security status */
  if (len >= CCID_HDR && n >= CCID_HDR && (msg[0] == CCID_PC_POWER_ON || msg[0] == CCID_PC_POWER_OFF) &&
      !(out[7] & CCID_CMD_FAILED)) m_verified = false;        /* a card reset that happened */
  if (apdu && alen >= 4u && n >= CCID_HDR + 2u && msg[0] == CCID_PC_XFR_BLOCK && out[0] == CCID_RDR_DATA_BLOCK) {
    uint16_t sw = (uint16_t)(out[n - 2u] << 8 | out[n - 1u]);
    uint8_t ins = apdu[1];
    bool chained = (apdu[0] & 0x10u) != 0u;
    bool compared = (sw & 0xFFF0u) == 0x63C0u || sw == 0x6983u || sw == 0x6581u;   /* check_pin ran and failed */
    if (ins == 0x20u && !chained) {
      if (apdu[2] == 0xFFu && sw == 0x9000u) m_verified = false;
      else if (alen > 5u && sw == 0x9000u) m_verified = true;
      else if (alen > 5u && compared) m_verified = false;
    }
    /* CHANGE REFERENCE: the old PIN was compared (63Cx / 6983 / 6581 after the counter write) -> not verified */
    if (ins == 0x24u && alen > 5u && compared) m_verified = false;
  }
  /* CHANGE REFERENCE pending: check_pin passed and cleared the status until the owner's answer */
  if (apdu && alen > 5u && msg[0] == CCID_PC_XFR_BLOCK && apdu[1] == 0x24u && ccid_busy() && piv_pending() == PIV_OP_PIN)
    m_verified = false;
  if (getenv("FUZZ_DEBUG")) {
    fprintf(stderr, "  step %u msg %02X len %u", step, len ? msg[0] : 0, len);
    if (apdu && alen >= 4u) fprintf(stderr, " apdu %02X %02X %02X %02X lc %u", apdu[0], apdu[1], apdu[2], apdu[3], alen > 4u ? apdu[4] : 0);
    fprintf(stderr, " -> n %u st %02X", n, n >= CCID_HDR ? out[7] : 0);
    if (n >= CCID_HDR + 2u) fprintf(stderr, " sw %02X%02X", out[n - 2u], out[n - 1u]);
    fprintf(stderr, " busy %d op %d model_verified %d\n", ccid_busy(), piv_pending(), m_verified);
  }
  if (ccid_busy() && piv_pending() == PIV_OP_SIGN) ORACLE(m_verified, "SIGN pending without a verified PIN");
  free(m);
  free(out);
  return n;
}

static uint16_t xfr(const uint8_t *apdu, uint16_t alen)
{
  uint8_t msg[CCID_HDR + 300];
  if (alen > 290u) alen = 290u;
  memset(msg, 0, CCID_HDR);
  msg[0] = CCID_PC_XFR_BLOCK;
  msg[1] = (uint8_t)alen;
  msg[2] = (uint8_t)(alen >> 8);
  msg[6] = seq++;
  memcpy(msg + CCID_HDR, apdu, alen);
  return send_msg(msg, (uint16_t)(CCID_HDR + alen), apdu, alen);
}

static void simple(uint8_t type)
{
  uint8_t msg[CCID_HDR + 8] = { 0 };
  msg[0] = type;
  msg[6] = seq++;
  uint16_t len = CCID_HDR;
  if (type == 0x61u) { msg[1] = 7; msg[7] = b() & 1u; len = CCID_HDR + 7u; }
  (void)send_msg(msg, len, NULL, 0);
}

/* APDU with header + optional data from the input + optional Le */
static uint16_t apdu_hdr(uint8_t *a, uint8_t cla, uint8_t ins, uint8_t p1, uint8_t p2)
{
  a[0] = cla; a[1] = ins; a[2] = p1; a[3] = p2;
  return 4;
}

static void owner(bool allow)
{
  if (!ccid_busy()) {
    uint8_t out[CCID_MSG_MAX];
    ORACLE(ccid_resume(allow, out) == 0u, "resume answered without a pending request");
    return;
  }
  piv_op_t op = piv_pending();
  piv_slot_t before;
  uint8_t d_before[32];
  snapshot(&before, d_before);
  int sc = sign_calls;
  uint8_t *out = malloc(CCID_MSG_MAX);
  uint16_t n = ccid_resume(allow, out);
  st_resume++;
  check_answer(out, n);
  ORACLE(n >= CCID_HDR, "no answer to a pending request");
  int signs = sign_calls - sc;
  if (!allow) ORACLE(signs == 0, "signature after a refusal");
  if (op == PIV_OP_SIGN) ORACLE(signs <= 1, "more than one signature per approval");
  if (op != PIV_OP_SIGN && op != PIV_OP_GENERATE) ORACLE(signs == 0, "signature for a non-sign operation");
  if (allow && op == PIV_OP_SIGN && signs) { st_signs++; st_approved++; }
  piv_slot_t store;                           /* shadow: the effective slot after the answer */
  piv_port_load(&store);
  bool key_changed = memcmp(d_before, store_d, 32) != 0 || memcmp(before.pub, store.pub, 65) != 0;
  bool cert_changed = before.cert_len != store.cert_len || memcmp(before.cert, store.cert, before.cert_len) != 0;
  bool pin_changed = memcmp(before.pin, store.pin, PIV_PIN_LEN) != 0;
  if (!allow || op != PIV_OP_GENERATE) ORACLE(!key_changed, "key changed without an approved GENERATE");
  if (!allow || (op != PIV_OP_GENERATE && op != PIV_OP_CERT)) ORACLE(!cert_changed, "certificate changed unapproved");
  if (!allow || op != PIV_OP_PIN) ORACLE(!pin_changed, "PIN changed without an approved PIN change");
  if (allow && op == PIV_OP_GENERATE && key_changed) st_gen++;
  if (allow && op == PIV_OP_CERT && cert_changed) st_cert++;
  if (allow && op == PIV_OP_PIN) {
    if (pin_changed) st_pin++;
    if (n >= CCID_HDR + 2u && out[n - 2u] == 0x90u && out[n - 1u] == 0x00u) m_verified = true;
  }
  ORACLE(!ccid_busy(), "still pending after the owner answered");
  free(out);
}

static void pin_bytes(uint8_t *p, bool right)
{
  piv_slot_t s;
  piv_port_load(&s);
  if (right) {
    memcpy(p, s.pin, PIV_PIN_LEN);
  } else {
    for (unsigned i = 0; i < PIV_PIN_LEN; i++) p[i] = (uint8_t)(i < 6 ? '0' + (b() % 10u) : (b() & 1u ? 0xFFu : b()));
  }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  in = data; in_len = size; in_pos = 0; step = 0; seq = 0;
  present = true; stored = false; memset(&store, 0, sizeof(store)); memset(store_d, 0, 32);
  saves = 0; sign_calls = 0; fail_saves = false;
  m_verified = false;
  ccid_init();
  uint8_t a[300];
  while (in_pos < in_len && step < 400u) {
    step++;
    uint8_t op = b() % 25u;
    uint16_t n = 0;
    switch (op) {
      case 0: simple(CCID_PC_POWER_ON); break;
      case 1: simple(CCID_PC_POWER_OFF); break;
      case 2: simple(CCID_PC_SLOT_STATUS); break;
      case 3: simple(CCID_PC_ABORT); break;
      case 4: simple((uint8_t[]){ 0x61, 0x6C, 0x6D, 0x6B, 0x00, 0x70 }[b() % 6u]); break;
      case 5: {                                                 /* SELECT (full / partial / wrong AID) */
        n = apdu_hdr(a, 0x00, 0xA4, b() & 1u ? 0x04 : b(), 0x00);
        uint8_t l = (uint8_t)(5u + b() % 7u);
        a[n++] = l; memcpy(a + n, AID, l); if (b() % 4u == 0u) a[n + b() % l] ^= 1u; n = (uint16_t)(n + l);
        a[n++] = 0x00;
        xfr(a, n);
        break;
      }
      case 6: case 7: {                                         /* VERIFY right / wrong / status / reset */
        uint8_t k = b() % 5u;
        n = apdu_hdr(a, 0x00, 0x20, k == 3u ? 0xFF : 0x00, 0x80);
        if (k <= 2u) { a[n++] = PIV_PIN_LEN; pin_bytes(a + n, op == 6 && k != 2u); n = (uint16_t)(n + PIV_PIN_LEN); }
        xfr(a, n);
        break;
      }
      case 8: case 9: {                                         /* GENERAL AUTHENTICATE (valid / mutated) */
        n = apdu_hdr(a, 0x00, 0x87, 0x11, 0x9A);
        uint8_t t[40] = { 0x7C, 0x24, 0x82, 0x00, 0x81, 0x20 };
        for (int i = 0; i < 32; i++) t[6 + i] = b();
        uint8_t tl = 38;
        if (op == 9) {                                         /* mutate one byte / truncate / reorder */
          uint8_t how = b() % 4u;
          if (how == 0u) t[b() % 6u] = b();
          else if (how == 1u) tl = (uint8_t)(b() % 38u);
          else if (how == 2u) { t[2] = 0x81; t[3] = 0x20; memmove(t + 4, t + 6, 32); t[36] = 0x82; t[37] = 0x00; }
          else { t[1] = 0x26; t[38] = 0x82; t[39] = 0x00; tl = 40; }
        }
        if (tl) { a[n++] = tl; memcpy(a + n, t, tl); n = (uint16_t)(n + tl); }
        if (b() & 1u) a[n++] = 0x00;
        xfr(a, n);
        break;
      }
      case 10: {                                                /* GENERATE */
        n = apdu_hdr(a, 0x00, 0x47, 0x00, b() & 7u ? 0x9A : b());
        static const uint8_t g[] = { 0xAC, 0x03, 0x80, 0x01, 0x11 };
        a[n++] = sizeof(g); memcpy(a + n, g, sizeof(g)); if (b() % 4u == 0u) a[n + b() % sizeof(g)] = b();
        n = (uint16_t)(n + sizeof(g));
        xfr(a, n);
        break;
      }
      case 11: {                                                /* PUT DATA cert 9A, chained in pieces */
        uint16_t cl = (uint16_t)(1u + (b() | (b() & 3u) << 8));
        uint8_t obj[1400];
        uint16_t o = 0;
        obj[o++] = 0x5C; obj[o++] = 0x03; obj[o++] = 0x5F; obj[o++] = 0xC1; obj[o++] = (uint8_t)(b() & 1u ? 0x05 : b());
        uint16_t inner = (uint16_t)(4u + cl + 5u);
        obj[o++] = 0x53; obj[o++] = 0x82; obj[o++] = (uint8_t)(inner >> 8); obj[o++] = (uint8_t)inner;
        obj[o++] = 0x70; obj[o++] = 0x82; obj[o++] = (uint8_t)(cl >> 8); obj[o++] = (uint8_t)cl;
        uint16_t sl = cl > 4u ? (uint16_t)(cl - 4u) : 0u;
        if (cl >= 4u) { obj[o++] = 0x30; obj[o++] = 0x82; obj[o++] = (uint8_t)(sl >> 8); obj[o++] = (uint8_t)sl; }
        for (uint16_t i = 0; i < sl && o < sizeof(obj) - 8u; i++) obj[o++] = b();
        obj[o++] = 0x71; obj[o++] = 0x01; obj[o++] = (uint8_t)(b() % 4u == 0u);
        obj[o++] = 0xFE; obj[o++] = 0x00;
        uint16_t off = 0;
        while (off < o) {
          uint16_t piece = (uint16_t)(1u + b() % 255u);
          if (piece > o - off) piece = (uint16_t)(o - off);
          bool last = off + piece >= o;
          n = apdu_hdr(a, last ? 0x00 : 0x10, 0xDB, 0x3F, 0xFF);
          a[n++] = (uint8_t)piece; memcpy(a + n, obj + off, piece); n = (uint16_t)(n + piece);
          xfr(a, n);
          off = (uint16_t)(off + piece);
          if (ccid_busy() || b() % 32u == 0u) break;
        }
        break;
      }
      case 12: {                                                /* CHANGE REFERENCE DATA */
        n = apdu_hdr(a, 0x00, 0x24, 0x00, 0x80);
        a[n++] = 16; pin_bytes(a + n, b() & 1u); n = (uint16_t)(n + 8u);
        for (int i = 0; i < 8; i++) a[n++] = (uint8_t)(i < 6 ? '0' + (b() % 10u) : (b() & 3u ? 0xFFu : b()));
        xfr(a, n);
        break;
      }
      case 13: {                                                /* GET DATA */
        static const uint8_t tags[][3] = { { 0x7E }, { 0x5F, 0xC1, 0x02 }, { 0x5F, 0xC1, 0x05 }, { 0x5F, 0xC1, 0x01 } };
        uint8_t k = b() % 4u;
        uint8_t tl = k == 0u ? 1u : 3u;
        n = apdu_hdr(a, 0x00, 0xCB, 0x3F, 0xFF);
        a[n++] = (uint8_t)(2u + tl); a[n++] = 0x5C; a[n++] = tl; memcpy(a + n, tags[k], tl); n = (uint16_t)(n + tl);
        a[n++] = b();
        xfr(a, n);
        break;
      }
      case 14: {                                                /* GET RESPONSE */
        n = apdu_hdr(a, 0x00, 0xC0, 0x00, 0x00);
        a[n++] = b();
        xfr(a, n);
        break;
      }
      case 15: {                                                /* raw APDU */
        uint16_t l = (uint16_t)(b() % 270u);
        for (uint16_t i = 0; i < l; i++) a[i] = b();
        xfr(a, l);
        break;
      }
      case 16: {                                                /* raw CCID message (bad lengths, slots, types) */
        uint8_t msg[CCID_HDR + 280];
        uint16_t l = (uint16_t)(b() % (CCID_HDR + 280u));
        for (uint16_t i = 0; i < l; i++) msg[i] = b();
        (void)send_msg(msg, l, l > CCID_HDR ? msg + CCID_HDR : NULL, l > CCID_HDR ? (uint16_t)(l - CCID_HDR) : 0u);
        break;
      }
      case 17: case 18: owner(op == 17); break;
      case 19: {
        uint8_t *out = malloc(CCID_MSG_MAX);
        bool was = ccid_busy();
        uint16_t c = ccid_cancel(out);
        ORACLE(was ? (c == CCID_HDR && out[8] == CCID_ERR_ABORTED) : c == 0u, "cancel answer");
        ORACLE(!ccid_busy(), "pending after cancel");
        free(out);
        break;
      }
      case 20:                                                  /* vault locked / unlocked */
        present = !present;
        if (!present) { ccid_card_removed(); m_verified = false; ORACLE(!ccid_busy(), "pending after removal"); }
        break;
      case 21: if (ccid_busy()) { uint8_t out[CCID_MSG_MAX]; check_answer(out, ccid_time_extension(out)); } break;
      case 22: fail_saves = !fail_saves; break;
      case 23: {                                                /* macro: power on, key, right PIN, valid sign request */
        simple(CCID_PC_POWER_ON);
        if (!(stored && store.has_key) && !ccid_busy()) {
          static const uint8_t g[] = { 0x00, 0x47, 0x00, 0x9A, 0x05, 0xAC, 0x03, 0x80, 0x01, 0x11 };
          xfr(g, sizeof(g));
          owner(true);
        }
        n = apdu_hdr(a, 0x00, 0x20, 0x00, 0x80);
        a[n++] = PIV_PIN_LEN; pin_bytes(a + n, true); n = (uint16_t)(n + PIV_PIN_LEN);
        xfr(a, n);
        n = apdu_hdr(a, 0x00, 0x87, 0x11, 0x9A);
        uint8_t t[38] = { 0x7C, 0x24, 0x82, 0x00, 0x81, 0x20 };
        for (int i = 0; i < 32; i++) t[6 + i] = b();
        a[n++] = sizeof(t); memcpy(a + n, t, sizeof(t)); n = (uint16_t)(n + sizeof(t)); a[n++] = 0x00;
        xfr(a, n);
        break;
      }
      default: break;
    }
  }
  return 0;
}

void fuzz_report(void)
{
  printf("fuzz_ccid: %lu messages, %lu owner answers, approved signatures %lu, new keys %lu, certificates %lu, "
         "PIN changes %lu\n", st_msgs, st_resume, st_approved, st_gen, st_cert, st_pin);
}
