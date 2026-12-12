/* Minimal PIV applet, see piv.h. Plain C: platform calls go through piv_port.h. */
#include "piv.h"

#include <string.h>

#include "kconfirm.h"
#include "kernel.h"
#include "piv_der.h"
#include "piv_port.h"
#include "piv_scan.h"
#include "secret_ram.h"

#define SW_OK              0x9000u
#define SW_WRONG_LENGTH    0x6700u
#define SW_SECURITY        0x6982u   /* PIN not verified / owner refused */
#define SW_PIN_BLOCKED     0x6983u
#define SW_COND_NOT_SAT    0x6985u
#define SW_WRONG_DATA      0x6A80u
#define SW_FUNC_NOT_SUPP   0x6A81u
#define SW_NOT_FOUND       0x6A82u
#define SW_WRONG_P1P2      0x6A86u
#define SW_INS_NOT_SUPP    0x6D00u
#define SW_CLA_NOT_SUPP    0x6E00u
#define SW_MEMORY          0x6581u

#define INS_SELECT         0xA4u
#define INS_GET_DATA       0xCBu
#define INS_VERIFY         0x20u
#define INS_CHANGE_REF     0x24u
#define INS_GENERATE       0x47u
#define INS_PUT_DATA       0xDBu
#define INS_GENERAL_AUTH   0x87u
#define INS_GET_RESPONSE   0xC0u

#define SLOT_9A            0x9Au
#define ALG_ECC_P256       0x11u
#define PIN_REF            0x80u

#define CHAIN_MAX          PIV_SCAN_MAX           /* PUT DATA of a certificate */
#define RESP_MAX           (PIV_CERT_MAX + 16u)   /* GET DATA of a certificate */

static const uint8_t PIV_AID[11] = { 0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00 };
static const char CERT_CN[] = "InkVault PIV 9A";

static struct {
  bool selected;
  bool verified;
  bool loaded;
  piv_slot_t slot;
  /* command chaining */
  uint8_t chain_ins, chain_p1, chain_p2;
  uint16_t chain_len;
  uint8_t chain[CHAIN_MAX];
  /* long response, sent in pieces (61xx / GET RESPONSE) */
  uint16_t resp_len, resp_off;
  uint8_t resp[RESP_MAX];
  /* pending operation */
  piv_op_t op;
  uint8_t hash[32];
  uint8_t newpin[PIV_PIN_LEN];
  uint16_t le;
} p SECRET_RAM;

/* ------------------------------------------------------------------ */

static bool load(void)
{
  if (p.loaded) return true;
  if (!piv_port_load(&p.slot)) return false;
  p.loaded = true;
  return true;
}

void piv_reset(void)
{
  piv_port_wipe(&p, sizeof(p));
  p.selected = true;          /* PIV is the default (only) application */
}

/* Answer with data from p.resp (offset p.resp_off), at most le bytes, then
 * SW 9000 or 61xx when more is left. */
static void send_resp(uint16_t le, uint8_t *rsp, uint16_t *rsp_len)
{
  uint16_t left = (uint16_t)(p.resp_len - p.resp_off);
  uint16_t n = left < le ? left : le;
  memcpy(rsp, p.resp + p.resp_off, n);
  p.resp_off = (uint16_t)(p.resp_off + n);
  left = (uint16_t)(left - n);
  if (left == 0u) {
    p.resp_len = p.resp_off = 0;
    rsp[n] = 0x90;
    rsp[n + 1u] = 0x00;
  } else {
    rsp[n] = 0x61;
    rsp[n + 1u] = (uint8_t)(left > 0xFFu ? 0x00u : left);
  }
  *rsp_len = (uint16_t)(n + 2u);
}

static void sw(uint16_t s, uint8_t *rsp, uint16_t *rsp_len)
{
  rsp[0] = (uint8_t)(s >> 8);
  rsp[1] = (uint8_t)s;
  *rsp_len = 2;
}

/* ------------------------------------------------------------------ */
/* data objects */

static uint16_t obj_discovery(uint8_t *o)
{
  uint16_t n = der_put_hdr(o, 0x7E, 18);
  n = (uint16_t)(n + der_put_hdr(o + n, 0x4F, sizeof(PIV_AID)));
  memcpy(o + n, PIV_AID, sizeof(PIV_AID)); n = (uint16_t)(n + sizeof(PIV_AID));
  n = (uint16_t)(n + der_put_hdr(o + n, 0x5F2F, 2));
  o[n++] = 0x40;               /* PIV PIN only, no global PIN */
  o[n++] = 0x00;
  return n;
}

static uint16_t obj_chuid(uint8_t *o)
{
  /* FASC-N for a non-federal issuer (agency code 9999, all zeros otherwise) */
  static const uint8_t fascn[25] = { 0xD4, 0xE7, 0x39, 0xDA, 0x73, 0x9C, 0xED, 0x39, 0xCE, 0x73, 0x9D, 0x83, 0x68,
                                     0x58, 0x21, 0x08, 0x42, 0x10, 0x84, 0x21, 0xC8, 0x42, 0x10, 0xC3, 0xEB };
  uint8_t c[64];
  uint16_t n = der_put_hdr(c, 0x30, sizeof(fascn));
  memcpy(c + n, fascn, sizeof(fascn)); n = (uint16_t)(n + sizeof(fascn));
  n = (uint16_t)(n + der_put_hdr(c + n, 0x34, 16));
  piv_port_guid(c + n); n = (uint16_t)(n + 16u);
  n = (uint16_t)(n + der_put_hdr(c + n, 0x35, 8));
  memcpy(c + n, "20491231", 8); n = (uint16_t)(n + 8u);
  c[n++] = 0x3E; c[n++] = 0x00;     /* no issuer signature */
  c[n++] = 0xFE; c[n++] = 0x00;     /* error detection code */
  uint16_t h = der_put_hdr(o, 0x53, n);
  memcpy(o + h, c, n);
  return (uint16_t)(h + n);
}

static uint16_t obj_cert(uint8_t *o)
{
  uint16_t cl = p.slot.cert_len;
  uint16_t inner = (uint16_t)(1u + der_len_size(cl) + cl + 3u + 2u);
  uint16_t n = der_put_hdr(o, 0x53, inner);
  n = (uint16_t)(n + der_put_hdr(o + n, 0x70, cl));
  memcpy(o + n, p.slot.cert, cl); n = (uint16_t)(n + cl);
  o[n++] = 0x71; o[n++] = 0x01; o[n++] = 0x00;   /* not compressed */
  o[n++] = 0xFE; o[n++] = 0x00;
  return n;
}

/* ------------------------------------------------------------------ */
/* commands */

/* Run one of the piv_scan.h parsers on a copy of the command data (on the device: unprivileged,
 * in the sandbox). Returns its status word, 0 with *off / *vlen checked against lc. */
static uint16_t scan(piv_scan_fn fn, const uint8_t *d, uint16_t lc, uint16_t *off, uint16_t *vlen)
{
  if (lc > PIV_SCAN_MAX) return SW_WRONG_LENGTH;
  piv_scan_t *sc = (piv_scan_t *)piv_port_scan_area();
  memset(sc, 0, sizeof(*sc));
  sc->len = lc;
  memcpy(sc->in, d, lc);
  uint32_t r = piv_port_scan(fn, sc);
  *off = sc->off;
  *vlen = sc->vlen;
  piv_port_wipe(sc, sizeof(*sc));
  if (r != 0u) return (r == SW_FUNC_NOT_SUPP || r == SW_WRONG_LENGTH) ? (uint16_t)r : SW_WRONG_DATA;
  if ((uint32_t)*off + *vlen > lc) return SW_WRONG_DATA;      /* never trust the result */
  return 0;
}

static uint16_t cmd_select(const uint8_t *d, uint16_t lc, uint8_t p1)
{
  if (p1 != 0x04u) return SW_NOT_FOUND;
  if (lc < 5u || lc > sizeof(PIV_AID) || memcmp(d, PIV_AID, lc) != 0) {
    p.selected = false;
    p.verified = false;                    /* leaving PIV drops the PIN state */
    return SW_NOT_FOUND;
  }
  p.selected = true;
  static const char label[] = "InkVault PIV";
  uint8_t *o = p.resp;
  uint16_t inner = (uint16_t)(2u + 6u + 2u + 7u + 2u + (sizeof(label) - 1u) + 2u + 3u + 2u);
  uint16_t n = der_put_hdr(o, 0x61, inner);
  static const uint8_t pix[] = { 0x4F, 0x06, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00,
                                 0x79, 0x07, 0x4F, 0x05, 0xA0, 0x00, 0x00, 0x03, 0x08 };
  memcpy(o + n, pix, sizeof(pix)); n = (uint16_t)(n + sizeof(pix));
  n = (uint16_t)(n + der_put_hdr(o + n, 0x50, sizeof(label) - 1u));
  memcpy(o + n, label, sizeof(label) - 1u); n = (uint16_t)(n + sizeof(label) - 1u);
  static const uint8_t algs[] = { 0xAC, 0x05, 0x80, 0x01, ALG_ECC_P256, 0x06, 0x00 };
  memcpy(o + n, algs, sizeof(algs)); n = (uint16_t)(n + sizeof(algs));
  p.resp_len = n;
  p.resp_off = 0;
  return SW_OK;
}

static uint16_t cmd_get_data(const uint8_t *d, uint16_t lc, uint8_t p1, uint8_t p2)
{
  if (p1 != 0x3Fu || p2 != 0xFFu) return SW_WRONG_P1P2;
  uint16_t off = 0, vl = 0;
  uint16_t r = scan(piv_scan_get_data, d, lc, &off, &vl);
  if (r != 0u) return r;
  if (vl == 0u || vl > 3u) return SW_WRONG_DATA;
  uint32_t tag = 0;
  for (uint16_t i = 0; i < vl; i++) tag = (tag << 8) | d[off + i];
  if (tag == 0x7Eu) {
    p.resp_len = obj_discovery(p.resp);
  } else if (tag == 0x5FC102u) {
    p.resp_len = obj_chuid(p.resp);
  } else if (tag == 0x5FC105u) {
    if (!load()) return SW_MEMORY;
    if (!p.slot.has_key || p.slot.cert_len == 0u) return SW_NOT_FOUND;
    p.resp_len = obj_cert(p.resp);
  } else {
    return SW_NOT_FOUND;
  }
  p.resp_off = 0;
  return SW_OK;
}

static bool pin_format_ok(const uint8_t pin[PIV_PIN_LEN])
{
  uint16_t n = 0;
  while (n < PIV_PIN_LEN && pin[n] != 0xFFu) {
    if (pin[n] < '0' || pin[n] > '9') return false;
    n++;
  }
  for (uint16_t i = n; i < PIV_PIN_LEN; i++) {
    if (pin[i] != 0xFFu) return false;
  }
  return n >= 6u;
}

static bool pin_equal(const uint8_t *a, const uint8_t *b)
{
  uint8_t acc = 0;
  for (uint16_t i = 0; i < PIV_PIN_LEN; i++) acc |= (uint8_t)(a[i] ^ b[i]);
  return acc == 0u;
}

/* Check the PIN against the stored one, update the tries counter. */
/* Check the PIN against the stored one. The tries counter is decremented and
 * stored BEFORE the compare (a reset or power cut cannot refresh tries) and
 * restored only after a match. */
static uint16_t check_pin(const uint8_t pin[PIV_PIN_LEN])
{
  if (p.slot.tries == 0u || p.slot.tries > PIV_PIN_TRIES) return SW_PIN_BLOCKED;
  p.verified = false;
  p.slot.tries--;
  if (!piv_port_save_tries(p.slot.tries)) {
    p.loaded = false;                     /* state unknown: reload, no compare */
    return SW_MEMORY;
  }
  if (!pin_equal(pin, p.slot.pin)) {
    return p.slot.tries ? (uint16_t)(0x63C0u | p.slot.tries) : SW_PIN_BLOCKED;
  }
  p.slot.tries = PIV_PIN_TRIES;
  if (!piv_port_save_tries(p.slot.tries)) {
    p.loaded = false;
    return SW_MEMORY;
  }
  return SW_OK;
}

static uint16_t cmd_verify(const uint8_t *d, uint16_t lc, uint8_t p1, uint8_t p2)
{
  if (p2 != PIN_REF) return SW_WRONG_P1P2;
  if (!load()) return SW_MEMORY;
  if (p1 == 0xFFu) {                      /* reset the security status */
    if (lc != 0u) return SW_WRONG_LENGTH;
    p.verified = false;
    return SW_OK;
  }
  if (p1 != 0x00u) return SW_WRONG_P1P2;
  if (lc == 0u) {                         /* status query */
    if (p.verified) return SW_OK;
    return p.slot.tries ? (uint16_t)(0x63C0u | p.slot.tries) : SW_PIN_BLOCKED;
  }
  if (lc != PIV_PIN_LEN) return SW_WRONG_LENGTH;
  uint16_t r = check_pin(d);
  p.verified = (r == SW_OK);
  return r;
}

/* PIN change: the old PIN is checked (and counted) first, then the owner
 * confirms on the device (a PIN change over CCID needs the screen). */
static uint16_t cmd_change_ref(const uint8_t *d, uint16_t lc, uint8_t p1, uint8_t p2)
{
  if (p2 != PIN_REF || p1 != 0x00u) return SW_WRONG_P1P2;
  if (lc != 2u * PIV_PIN_LEN) return SW_WRONG_LENGTH;
  if (!load()) return SW_MEMORY;
  if (!pin_format_ok(d + PIV_PIN_LEN)) return SW_WRONG_DATA;
  uint16_t r = check_pin(d);
  if (r != SW_OK) return r;
  memcpy(p.newpin, d + PIV_PIN_LEN, PIV_PIN_LEN);
  p.op = PIV_OP_PIN;
  return 0;
}

static uint16_t cmd_generate(const uint8_t *d, uint16_t lc, uint8_t p1, uint8_t p2)
{
  if (p1 != 0x00u || p2 != SLOT_9A) return SW_WRONG_P1P2;
  uint16_t off = 0, algl = 0;
  uint16_t r = scan(piv_scan_generate, d, lc, &off, &algl);
  if (r != 0u) return r;
  if (algl != 1u || d[off] != ALG_ECC_P256) return SW_WRONG_DATA;
  if (!load()) return SW_MEMORY;
  p.op = PIV_OP_GENERATE;
  return 0;                               /* pending */
}

static uint16_t cmd_put_data(const uint8_t *d, uint16_t lc, uint8_t p1, uint8_t p2)
{
  if (p1 != 0x3Fu || p2 != 0xFFu) return SW_WRONG_P1P2;
  uint16_t off = 0, cl = 0;
  uint16_t r = scan(piv_scan_put_data, d, lc, &off, &cl);
  if (r != 0u) return r;
  if (cl == 0u || cl > PIV_CERT_MAX || d[off] != 0x30u) return SW_WRONG_DATA;
  if (!load()) return SW_MEMORY;
  if (!p.slot.has_key) return SW_COND_NOT_SAT;
  /* keep the certificate in the chain buffer until the owner decides */
  memmove(p.chain, d + off, cl);
  p.chain_len = cl;
  p.op = PIV_OP_CERT;
  return 0;
}

static uint16_t cmd_general_auth(const uint8_t *d, uint16_t lc, uint8_t p1, uint8_t p2)
{
  if (p2 != SLOT_9A || p1 != ALG_ECC_P256) return SW_WRONG_P1P2;
  /* strict template: the data is exactly one 7C TLV holding exactly
   * one empty 82 (response wanted) and one 81 with a 32-byte digest */
  uint16_t off = 0, vl = 0;
  uint16_t r = scan(piv_scan_auth, d, lc, &off, &vl);
  if (r != 0u) return r;
  if (vl != 32u) return SW_WRONG_DATA;
  if (!load()) return SW_MEMORY;
  if (!p.slot.has_key) return SW_COND_NOT_SAT;
  if (!p.verified) return SW_SECURITY;
  memcpy(p.hash, d + off, 32);
  p.op = PIV_OP_SIGN;
  return 0;
}

/* ------------------------------------------------------------------ */

typedef struct {
  const uint8_t *d;
  const uint8_t *pub;
} sign_ctx_t;

static uint16_t cert_sign_cb(const uint8_t hash[32], uint8_t *sig_der, void *ctx)
{
  const sign_ctx_t *k = ctx;
  uint8_t r[32], s[32];
  uint16_t n = 0;
  if (piv_port_sign(k->d, k->pub, hash, r, s)) n = der_ecdsa_sig(r, s, sig_der);
  piv_port_wipe(r, sizeof(r));
  piv_port_wipe(s, sizeof(s));
  return n;
}

static bool hash_cb(const void *data, uint16_t len, uint8_t out[32])
{
  return piv_port_sha256(data, len, out);
}

/* New key + self-signed certificate in slot 9A; PIN state is kept. */
static bool generate(void)
{
  uint8_t d[PIV_P256_LEN], pub[PIV_P256_PUB], serial[8];
  bool ok = load() && piv_port_keygen(d, pub) && piv_port_random(serial, sizeof(serial));
  if (ok) {
    sign_ctx_t k = { d, pub };
    uint16_t cl = der_selfsigned_cert(CERT_CN, serial, pub, hash_cb, cert_sign_cb, &k, p.slot.cert, PIV_CERT_MAX);
    ok = cl != 0u;
    if (ok) {
      memcpy(p.slot.pub, pub, sizeof(pub));
      p.slot.cert_len = cl;
      p.slot.has_key = true;
      ok = piv_port_save(&p.slot, d);
    }
  }
  piv_port_wipe(d, sizeof(d));
  if (!ok) p.loaded = false;              /* reload the stored state next time */
  return ok;
}

static void finish_generate(uint8_t *rsp, uint16_t *rsp_len)
{
  if (!generate()) {
    sw(SW_MEMORY, rsp, rsp_len);
    return;
  }
  uint8_t *o = p.resp;
  uint16_t n = der_put_hdr(o, 0x7F49, 2u + PIV_P256_PUB);
  n = (uint16_t)(n + der_put_hdr(o + n, 0x86, PIV_P256_PUB));
  memcpy(o + n, p.slot.pub, PIV_P256_PUB);
  p.resp_len = (uint16_t)(n + PIV_P256_PUB);
  p.resp_off = 0;
  send_resp(p.le, rsp, rsp_len);
}

static void finish_sign(uint8_t *rsp, uint16_t *rsp_len)
{
  uint8_t d[PIV_P256_LEN], r[32], s[32], sig[72];
  bool ok = piv_port_priv(d) && piv_port_sign(d, p.slot.pub, p.hash, r, s);
  piv_port_wipe(d, sizeof(d));
  piv_port_wipe(p.hash, sizeof(p.hash));
  if (!ok) {
    sw(SW_MEMORY, rsp, rsp_len);
    return;
  }
  uint16_t sl = der_ecdsa_sig(r, s, sig);
  uint8_t *o = p.resp;
  uint16_t n = der_put_hdr(o, 0x7C, (uint16_t)(1u + der_len_size(sl) + sl));
  n = (uint16_t)(n + der_put_hdr(o + n, 0x82, sl));
  memcpy(o + n, sig, sl);
  p.resp_len = (uint16_t)(n + sl);
  p.resp_off = 0;
  send_resp(p.le, rsp, rsp_len);
}

static void finish_cert(uint8_t *rsp, uint16_t *rsp_len)
{
  memcpy(p.slot.cert, p.chain, p.chain_len);
  p.slot.cert_len = p.chain_len;
  p.chain_len = 0;
  if (!piv_port_save(&p.slot, NULL)) {
    p.loaded = false;
    sw(SW_MEMORY, rsp, rsp_len);
    return;
  }
  sw(SW_OK, rsp, rsp_len);
}

static void finish_pin(uint8_t *rsp, uint16_t *rsp_len)
{
  memcpy(p.slot.pin, p.newpin, PIV_PIN_LEN);
  piv_port_wipe(p.newpin, sizeof(p.newpin));
  if (!piv_port_save(&p.slot, NULL)) {
    p.loaded = false;
    p.verified = false;
    sw(SW_MEMORY, rsp, rsp_len);
    return;
  }
  p.verified = true;
  sw(SW_OK, rsp, rsp_len);
}

piv_op_t piv_pending(void)
{
  return p.op;
}

void piv_cancel(void)
{
  p.op = PIV_OP_NONE;
  piv_port_wipe(p.hash, sizeof(p.hash));
  piv_port_wipe(p.newpin, sizeof(p.newpin));
  p.chain_len = 0;
}

void piv_resume(bool allowed, uint8_t *rsp, uint16_t *rsp_len)
{
  piv_op_t op = p.op;
  p.op = PIV_OP_NONE;
  /* the application's "allowed" counts only after the owner held B4 on its screen (kconfirm.h) */
  if (allowed && kernel_serving((const void *)piv_resume) && !kconfirm_take(KC_OP_PIV, 0u)) allowed = false;
  if (op == PIV_OP_NONE) {
    sw(SW_COND_NOT_SAT, rsp, rsp_len);
    return;
  }
  if (!allowed) {
    piv_cancel();
    sw(SW_SECURITY, rsp, rsp_len);
    return;
  }
  if (op == PIV_OP_SIGN) finish_sign(rsp, rsp_len);
  else if (op == PIV_OP_GENERATE) finish_generate(rsp, rsp_len);
  else if (op == PIV_OP_PIN) finish_pin(rsp, rsp_len);
  else finish_cert(rsp, rsp_len);
}

piv_status_t piv_apdu(const uint8_t *cmd, uint16_t len, uint8_t *rsp, uint16_t *rsp_len)
{
  if (p.op != PIV_OP_NONE) {               /* the transport must not send while pending */
    sw(SW_COND_NOT_SAT, rsp, rsp_len);
    return PIV_DONE;
  }
  if (len < 4u) {
    sw(SW_WRONG_LENGTH, rsp, rsp_len);
    return PIV_DONE;
  }
  uint8_t cla = cmd[0], ins = cmd[1], p1 = cmd[2], p2 = cmd[3];
  uint16_t lc = 0, le = 256;
  const uint8_t *data = cmd + 5;
  if (len == 5u) {
    le = cmd[4] ? cmd[4] : 256u;
  } else if (len > 5u) {
    lc = cmd[4];
    if (lc == 0u || (len != 5u + lc && len != 6u + lc)) {   /* extended APDUs are not declared */
      sw(SW_WRONG_LENGTH, rsp, rsp_len);
      return PIV_DONE;
    }
    if (len == 6u + lc) le = cmd[5u + lc] ? cmd[5u + lc] : 256u;
  }
  if ((cla & ~0x10u) != 0x00u) {
    sw(SW_CLA_NOT_SUPP, rsp, rsp_len);
    return PIV_DONE;
  }

  if (ins == INS_GET_RESPONSE) {
    if (p.resp_off >= p.resp_len) {
      sw(SW_COND_NOT_SAT, rsp, rsp_len);
    } else {
      send_resp(le, rsp, rsp_len);
    }
    return PIV_DONE;
  }
  p.resp_len = p.resp_off = 0;             /* any other command drops a pending long answer */

  /* command chaining: collect the data, process at the last piece */
  if (p.chain_len && (ins != p.chain_ins || p1 != p.chain_p1 || p2 != p.chain_p2)) p.chain_len = 0;
  if ((cla & 0x10u) || p.chain_len) {
    if ((uint32_t)p.chain_len + lc > CHAIN_MAX) {
      p.chain_len = 0;
      sw(SW_WRONG_LENGTH, rsp, rsp_len);
      return PIV_DONE;
    }
    memcpy(p.chain + p.chain_len, data, lc);
    p.chain_len = (uint16_t)(p.chain_len + lc);
    p.chain_ins = ins; p.chain_p1 = p1; p.chain_p2 = p2;
    if (cla & 0x10u) {
      sw(SW_OK, rsp, rsp_len);
      return PIV_DONE;
    }
    data = p.chain;
    lc = p.chain_len;
  }

  uint16_t r;
  if (ins == INS_SELECT) {
    r = cmd_select(data, lc, p1);
  } else if (!p.selected) {
    r = SW_INS_NOT_SUPP;
  } else if (!piv_port_present()) {
    r = SW_COND_NOT_SAT;
  } else {
    switch (ins) {
      case INS_GET_DATA:     r = cmd_get_data(data, lc, p1, p2); break;
      case INS_VERIFY:       r = cmd_verify(data, lc, p1, p2); break;
      case INS_CHANGE_REF:   r = cmd_change_ref(data, lc, p1, p2); break;
      case INS_GENERATE:     r = cmd_generate(data, lc, p1, p2); break;
      case INS_PUT_DATA:     r = cmd_put_data(data, lc, p1, p2); break;
      case INS_GENERAL_AUTH: r = cmd_general_auth(data, lc, p1, p2); break;
      default:               r = SW_INS_NOT_SUPP; break;
    }
  }
  if (p.op != PIV_OP_CERT) p.chain_len = 0;   /* PUT DATA keeps the certificate there */
  if (r == 0u && p.op != PIV_OP_NONE) {
    p.le = le;
    *rsp_len = 0;
    return PIV_PENDING;
  }
  if (r == SW_OK && p.resp_len) {
    send_resp(le, rsp, rsp_len);
  } else {
    p.resp_len = 0;
    sw(r, rsp, rsp_len);
  }
  return PIV_DONE;
}

/* ------------------------------------------------------------------ */

bool piv_generate_now(void)
{
  if (kernel_serving((const void *)piv_generate_now) && !kconfirm_take(KC_OP_PIV, 0u)) return false;
  p.loaded = false;
  return generate();
}

bool piv_has_key(void)
{
  return load() && p.slot.has_key;
}

bool piv_public_key(uint8_t pub[65])
{
  if (!piv_has_key()) return false;
  memcpy(pub, p.slot.pub, PIV_P256_PUB);
  return true;
}

uint8_t piv_pin_tries(void)
{
  return load() ? p.slot.tries : 0u;
}

bool piv_pin_reset(void)
{
  if (kernel_serving((const void *)piv_pin_reset) && !kconfirm_take(KC_OP_PIV, 0u)) return false;
  if (!load()) return false;
  static const uint8_t def[PIV_PIN_LEN] = { '1', '2', '3', '4', '5', '6', 0xFF, 0xFF };
  memcpy(p.slot.pin, def, sizeof(def));
  p.slot.tries = PIV_PIN_TRIES;
  p.verified = false;
  return piv_port_save(&p.slot, NULL);
}
