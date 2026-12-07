/* Host tests for the smart-card mode: CCID message layer + PIV applet +
 * DER/certificate code, with a fake platform (piv_port.h) whose crypto is
 * OpenSSL. The self-signed certificate and every signature are verified with
 * OpenSSL; a short random-message run checks the parsers under ASan/UBSan.
 * Build and run: firmware/tests/host/run_ccid.sh */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/sha.h>
#include <openssl/x509.h>

#include "ccid.h"
#include "piv.h"
#include "piv_der.h"
#include "piv_port.h"
#include "ccid_fake_port.h"

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL %s:%d: ", __FILE__, __LINE__); \
                           printf(__VA_ARGS__); printf("\n"); } } while (0)

/* ------------------------------------------------------------------ */
/* helpers */

static uint8_t seq;
static uint8_t out[CCID_MSG_MAX];
static uint16_t out_len;

static uint16_t msg(uint8_t type, const uint8_t *data, uint16_t dlen, uint8_t b7)
{
  uint8_t m[CCID_MSG_MAX + 16];
  memset(m, 0, sizeof(m));
  m[0] = type;
  m[1] = (uint8_t)dlen;
  m[2] = (uint8_t)(dlen >> 8);
  m[6] = ++seq;
  m[7] = b7;
  if (dlen) memcpy(m + CCID_HDR, data, dlen);
  out_len = ccid_handle(m, (uint16_t)(CCID_HDR + dlen), out);
  return out_len;
}

static uint16_t sw_of(void) { return (uint16_t)((out[out_len - 2] << 8) | out[out_len - 1]); }

/* XfrBlock with an APDU; answers: data in out+10, SW last two bytes. */
static uint16_t xfr(const uint8_t *apdu, uint16_t len)
{
  msg(CCID_PC_XFR_BLOCK, apdu, len, 0);
  return out_len;
}

/* Send an APDU and collect the full answer through GET RESPONSE. */
static uint16_t transact(const uint8_t *apdu, uint16_t len, uint8_t *data, uint16_t *dlen)
{
  *dlen = 0;
  xfr(apdu, len);
  if (out_len < CCID_HDR + 2u) return 0;
  for (;;) {
    uint16_t n = (uint16_t)(out_len - CCID_HDR - 2u);
    memcpy(data + *dlen, out + CCID_HDR, n);
    *dlen = (uint16_t)(*dlen + n);
    uint16_t s = sw_of();
    if ((s >> 8) != 0x61u) return s;
    uint8_t gr[5] = { 0x00, 0xC0, 0x00, 0x00, (uint8_t)s };
    xfr(gr, 5);
  }
}

static const uint8_t SELECT[] = { 0x00, 0xA4, 0x04, 0x00, 0x09, 0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x00 };
static const uint8_t GET_CERT[] = { 0x00, 0xCB, 0x3F, 0xFF, 0x05, 0x5C, 0x03, 0x5F, 0xC1, 0x05, 0x00 };
static const uint8_t GEN_9A[] = { 0x00, 0x47, 0x00, 0x9A, 0x05, 0xAC, 0x03, 0x80, 0x01, 0x11, 0x00 };

static uint8_t apdu_verify(uint8_t *a, const char *pin)
{
  uint8_t n = 0;
  a[n++] = 0x00; a[n++] = 0x20; a[n++] = 0x00; a[n++] = 0x80; a[n++] = 8;
  size_t pl = strlen(pin);
  for (size_t i = 0; i < 8; i++) a[n++] = (uint8_t)(i < pl ? pin[i] : 0xFF);
  return n;
}

static uint16_t apdu_auth(uint8_t *a, const uint8_t h[32])
{
  uint16_t n = 0;
  a[n++] = 0x00; a[n++] = 0x87; a[n++] = 0x11; a[n++] = 0x9A;
  a[n++] = 4 + 2 + 32;
  a[n++] = 0x7C; a[n++] = 2 + 2 + 32;
  a[n++] = 0x82; a[n++] = 0x00;
  a[n++] = 0x81; a[n++] = 32;
  memcpy(a + n, h, 32); n += 32;
  a[n++] = 0x00;
  return n;
}

static bool verify_sig(const uint8_t pub[65], const uint8_t h[32], const uint8_t *der, uint16_t len)
{
  EC_KEY *k = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
  EC_POINT *pt = EC_POINT_new(EC_KEY_get0_group(k));
  EC_POINT_oct2point(EC_KEY_get0_group(k), pt, pub, 65, NULL);
  EC_KEY_set_public_key(k, pt);
  const uint8_t *q = der;
  ECDSA_SIG *s = d2i_ECDSA_SIG(NULL, &q, len);
  int ok = s ? ECDSA_do_verify(h, 32, s, k) : -1;
  ECDSA_SIG_free(s);
  EC_POINT_free(pt);
  EC_KEY_free(k);
  return ok == 1 && q == der + len;
}

/* ------------------------------------------------------------------ */

static void test_der(void)
{
  uint8_t b[8];
  CHECK(der_put_hdr(b, 0x53, 5) == 2 && b[1] == 5, "short length");
  CHECK(der_put_hdr(b, 0x53, 200) == 3 && b[1] == 0x81 && b[2] == 200, "0x81 length");
  CHECK(der_put_hdr(b, 0x7F49, 300) == 5 && b[0] == 0x7F && b[2] == 0x82 && b[3] == 1 && b[4] == 44, "0x82 length");
  const uint8_t *v;
  uint16_t t, l;
  static const uint8_t ok[] = { 0x5F, 0xC1, 0x02, 0xAA, 0xBB };
  CHECK(der_get(ok, 5, &t, &v, &l) == 0 && 1, "3-byte tag is refused");
  static const uint8_t two[] = { 0x7F, 0x49, 0x02, 0xAA, 0xBB };
  CHECK(der_get(two, 5, &t, &v, &l) == 5 && t == 0x7F49 && l == 2, "two-byte tag");
  static const uint8_t trunc[] = { 0x53, 0x82, 0x01 };
  CHECK(der_get(trunc, 3, &t, &v, &l) == 0, "truncated length");
  static const uint8_t over[] = { 0x53, 0x05, 0x01 };
  CHECK(der_get(over, 3, &t, &v, &l) == 0, "value past the end");
  static const uint8_t indef[] = { 0x30, 0x80, 0x00, 0x00 };
  CHECK(der_get(indef, 4, &t, &v, &l) == 0, "indefinite length");
  uint8_t r[32] = { 0 }, s[32], sig[80];
  r[31] = 1;
  memset(s, 0xFF, 32);
  uint16_t n = der_ecdsa_sig(r, s, sig);
  CHECK(n == 2 + 3 + 35 && sig[2] == 2 && sig[3] == 1 && sig[4] == 1 && sig[6] == 33 && sig[7] == 0, "ECDSA DER");
}

static void test_ccid_basics(void)
{
  ccid_init();
  uint8_t al;
  const uint8_t *a = ccid_atr(&al);
  uint8_t x = 0;
  for (int i = 1; i < al; i++) x ^= a[i];
  CHECK(a[0] == 0x3B && x == 0, "ATR TCK");

  present = false;
  msg(CCID_PC_SLOT_STATUS, NULL, 0, 0);
  CHECK(out_len == 10 && out[0] == CCID_RDR_SLOT_STATUS && (out[7] & 3) == CCID_ICC_ABSENT && out[6] == seq,
        "absent slot status");
  msg(CCID_PC_POWER_ON, NULL, 0, 0);
  CHECK(out[0] == CCID_RDR_DATA_BLOCK && (out[7] & 0xC0) == CCID_CMD_FAILED && out[8] == CCID_ERR_ICC_MUTE,
        "power on without card");

  present = true;
  msg(CCID_PC_SLOT_STATUS, NULL, 0, 0);
  CHECK((out[7] & 3) == CCID_ICC_INACTIVE, "present, not powered");
  uint8_t sel[sizeof(SELECT)];
  memcpy(sel, SELECT, sizeof(sel));
  xfr(sel, sizeof(sel));
  CHECK(out[8] == CCID_ERR_ICC_MUTE, "XfrBlock before power on");
  msg(CCID_PC_POWER_ON, NULL, 0, 0);
  CHECK(out[0] == CCID_RDR_DATA_BLOCK && out_len == 10 + al && memcmp(out + 10, a, al) == 0 && out[7] == 0, "ATR");
  msg(CCID_PC_GET_PARAMS, NULL, 0, 0);
  CHECK(out[0] == CCID_RDR_PARAMS && out[9] == 1 && out_len == 17, "T=1 parameters");
  uint8_t t0[5] = { 0x11, 0x00, 0x00, 0x0A, 0x00 };
  msg(CCID_PC_SET_PARAMS, t0, 5, 0x00);
  CHECK(out[0] == CCID_RDR_PARAMS && (out[7] & 0xC0) == CCID_CMD_FAILED, "T=0 refused");
  msg(0x6A /* Secure */, NULL, 0, 0);
  CHECK(out[0] == CCID_RDR_SLOT_STATUS && (out[7] & 0xC0) == CCID_CMD_FAILED && out[8] == 0, "unsupported");

  uint8_t m[CCID_HDR] = { CCID_PC_SLOT_STATUS, 5, 0, 0, 0, 0, 9, 0, 0, 0 };
  CHECK(ccid_handle(m, CCID_HDR, out) == 10 && out[8] == CCID_ERR_BAD_LENGTH, "dwLength mismatch");
  m[1] = 0;
  m[5] = 1;
  CHECK(ccid_handle(m, CCID_HDR, out) == 10 && out[8] == CCID_ERR_BAD_SLOT, "bad slot");
  CHECK(ccid_handle(m, 5, out) == 0, "short message ignored");
}

static void test_piv_flow(void)
{
  uint8_t data[2048];
  uint16_t dl;
  uint8_t a[300];

  ccid_init();
  stored = false;
  present = true;
  msg(CCID_PC_POWER_ON, NULL, 0, 0);
  uint16_t s = transact(SELECT, sizeof(SELECT), data, &dl);
  CHECK(s == 0x9000 && data[0] == 0x61 && data[2] == 0x4F, "SELECT -> APT (sw %04X)", s);
  uint8_t disc[] = { 0x00, 0xCB, 0x3F, 0xFF, 0x03, 0x5C, 0x01, 0x7E, 0x00 };
  s = transact(disc, sizeof(disc), data, &dl);
  CHECK(s == 0x9000 && data[0] == 0x7E && dl == 20, "discovery");
  uint8_t chuid[] = { 0x00, 0xCB, 0x3F, 0xFF, 0x05, 0x5C, 0x03, 0x5F, 0xC1, 0x02, 0x00 };
  s = transact(chuid, sizeof(chuid), data, &dl);
  CHECK(s == 0x9000 && data[0] == 0x53, "CHUID");
  s = transact(GET_CERT, sizeof(GET_CERT), data, &dl);
  CHECK(s == 0x6A82, "no cert before key generation (%04X)", s);

  /* generate: pending, time extension, refused, then allowed */
  xfr(GEN_9A, sizeof(GEN_9A));
  CHECK(out_len == 0 && ccid_busy() && piv_pending() == PIV_OP_GENERATE, "generate pending");
  msg(CCID_PC_XFR_BLOCK, SELECT, sizeof(SELECT), 0);
  CHECK(out[8] == CCID_ERR_BUSY, "slot busy while pending");
  uint16_t n = ccid_time_extension(out);
  CHECK(n == 10 && (out[7] & 0xC0) == CCID_CMD_TIME_EXT, "time extension");
  out_len = ccid_resume(false, out);
  CHECK(sw_of() == 0x6982 && !stored, "refused generate");
  xfr(GEN_9A, sizeof(GEN_9A));
  out_len = ccid_resume(true, out);
  CHECK(sw_of() == 0x9000 && out[10] == 0x7F && out[11] == 0x49 && out[13] == 0x86 && stored && store.has_key,
        "generate allowed");
  CHECK(memcmp(out + 15, store.pub, 65) == 0, "returned public key = stored");

  /* certificate: chunked GET DATA, verified by OpenSSL */
  s = transact(GET_CERT, sizeof(GET_CERT), data, &dl);
  CHECK(s == 0x9000 && data[0] == 0x53, "cert object (%04X)", s);
  const uint8_t *obj, *cert;
  uint16_t ol, cl, t;
  CHECK(der_get(data, dl, &t, &obj, &ol) == dl && der_find(obj, ol, 0x70, &cert, &cl), "cert TLV");
  const uint8_t *q = cert;
  X509 *x = d2i_X509(NULL, &q, cl);
  CHECK(x != NULL && q == cert + cl, "certificate parses");
  if (x) {
    EVP_PKEY *pk = X509_get0_pubkey(x);
    CHECK(pk && X509_verify(x, pk) == 1, "self-signed certificate verifies");
    FILE *f = fopen(getenv("CERT_OUT") ? getenv("CERT_OUT") : "/dev/null", "wb");
    if (f) { fwrite(cert, 1, cl, f); fclose(f); }
    X509_free(x);
  }

  /* sign: PIN first */
  uint8_t h[32];
  SHA256((const uint8_t *)"login challenge", 15, h);
  uint16_t al = apdu_auth(a, h);
  s = transact(a, al, data, &dl);
  CHECK(s == 0x6982 && !ccid_busy(), "sign without PIN refused (%04X)", s);
  uint8_t vl = apdu_verify(a, "000000");
  s = transact(a, vl, data, &dl);
  CHECK(s == 0x63C2, "wrong PIN -> 2 tries (%04X)", s);
  uint8_t st[] = { 0x00, 0x20, 0x00, 0x80 };
  s = transact(st, 4, data, &dl);
  CHECK(s == 0x63C2, "PIN status (%04X)", s);
  vl = apdu_verify(a, "123456");
  s = transact(a, vl, data, &dl);
  CHECK(s == 0x9000 && store.tries == 3, "PIN ok, tries reset (%04X)", s);
  s = transact(st, 4, data, &dl);
  CHECK(s == 0x9000, "PIN status verified");

  al = apdu_auth(a, h);
  xfr(a, al);
  CHECK(out_len == 0 && piv_pending() == PIV_OP_SIGN, "sign pending");
  out_len = ccid_resume(false, out);
  CHECK(sw_of() == 0x6982, "owner refused sign");
  xfr(a, al);
  out_len = ccid_resume(true, out);
  CHECK(sw_of() == 0x9000 && out[10] == 0x7C, "signed");
  const uint8_t *dyn, *sig;
  uint16_t dyl, sl;
  CHECK(der_get(out + 10, (uint16_t)(out_len - 12), &t, &dyn, &dyl) && der_find(dyn, dyl, 0x82, &sig, &sl) &&
        verify_sig(store.pub, h, sig, sl), "signature verifies with the card key");

  /* digest exactly 32 bytes, strict 7C template */
  int sc0 = sign_calls;
  uint8_t a2[80];
  uint16_t n2 = 0;
  a2[n2++] = 0; a2[n2++] = 0x87; a2[n2++] = 0x11; a2[n2++] = 0x9A; a2[n2++] = 26;
  a2[n2++] = 0x7C; a2[n2++] = 24; a2[n2++] = 0x82; a2[n2++] = 0; a2[n2++] = 0x81; a2[n2++] = 20;
  memcpy(a2 + n2, h, 20); n2 += 20;
  s = transact(a2, n2, data, &dl);
  CHECK(s == 0x6A80 && !ccid_busy(), "20-byte digest refused (%04X)", s);
  al = apdu_auth(a, h);
  a[4]++; a[6]++; a[al - 1] = 0x99; a[al] = 0x00;          /* extra byte inside 7C */
  s = transact(a, (uint16_t)(al + 1), data, &dl);
  CHECK(s == 0x6A80, "trailing byte inside 7C refused (%04X)", s);
  al = apdu_auth(a, h);
  a[4]++; a[al - 1] = 0x00; a[al] = 0x00;                    /* byte after 7C */
  s = transact(a, (uint16_t)(al + 1), data, &dl);
  CHECK(s == 0x6A80, "byte after 7C refused (%04X)", s);
  n2 = 0;                                                     /* two 81 tags */
  a2[n2++] = 0; a2[n2++] = 0x87; a2[n2++] = 0x11; a2[n2++] = 0x9A; a2[n2++] = 2 + 2 + 2 + 34 + 34 - 32 - 2;
  a2[n2++] = 0x7C; a2[n2++] = 2 + 34 + 2;
  a2[n2++] = 0x82; a2[n2++] = 0; a2[n2++] = 0x81; a2[n2++] = 32; memcpy(a2 + n2, h, 32); n2 += 32;
  a2[n2++] = 0x81; a2[n2++] = 0;
  a2[4] = (uint8_t)(n2 - 5);
  s = transact(a2, n2, data, &dl);
  CHECK(s == 0x6A80, "duplicate 81 refused (%04X)", s);
  CHECK(sign_calls == sc0, "no signature for refused templates");
  uint8_t ga0[] = { 0x00, 0x87, 0x11, 0x9A };               /* no data at all */
  s = transact(ga0, 4, data, &dl);
  CHECK(s == 0x6A80 && !ccid_busy(), "GENERAL AUTHENTICATE without data (%04X)", s);
  uint8_t ga1[] = { 0x00, 0x87, 0x11, 0x9A, 0x00 };         /* case 2, Le only */
  s = transact(ga1, 5, data, &dl);
  CHECK(s == 0x6A80 && !ccid_busy(), "GENERAL AUTHENTICATE with Le only (%04X)", s);

  /* selecting another application drops the PIN state */
  uint8_t other[] = { 0x00, 0xA4, 0x04, 0x00, 0x05, 0xD2, 0x76, 0x00, 0x01, 0x24 };
  s = transact(other, sizeof(other), data, &dl);
  CHECK(s == 0x6A82, "other AID not found");
  s = transact(SELECT, sizeof(SELECT), data, &dl);
  s = transact(st, 4, data, &dl);
  CHECK(s != 0x9000, "PIN state dropped after deselect (%04X)", s);
  vl = apdu_verify(a, "123456");
  s = transact(a, vl, data, &dl);
  CHECK(s == 0x9000, "PIN again");

  /* host abort cancels the pending request; a later approval signs nothing */
  al = apdu_auth(a, h);
  xfr(a, al);
  CHECK(out_len == 0 && ccid_busy(), "sign pending before abort");
  uint16_t cn = ccid_cancel(out);
  CHECK(cn == 10 && out[0] == CCID_RDR_DATA_BLOCK && out[8] == CCID_ERR_ABORTED && !ccid_busy() &&
        piv_pending() == PIV_OP_NONE, "cancelled");
  CHECK(ccid_resume(true, out) == 0 && sign_calls == sc0, "approval after cancel does nothing");

  /* PUT DATA of a certificate with command chaining */
  uint8_t newcert[400];
  memcpy(newcert, store.cert, store.cert_len);
  uint16_t ncl = store.cert_len;
  newcert[ncl - 1] ^= 0x01;        /* any change: the device does not check the signature */
  uint8_t body[600];
  uint16_t bl = 0;
  body[bl++] = 0x5C; body[bl++] = 3; body[bl++] = 0x5F; body[bl++] = 0xC1; body[bl++] = 0x05;
  bl += der_put_hdr(body + bl, 0x53, (uint16_t)(1 + der_len_size(ncl) + ncl + 3));
  bl += der_put_hdr(body + bl, 0x70, ncl);
  memcpy(body + bl, newcert, ncl); bl += ncl;
  body[bl++] = 0x71; body[bl++] = 1; body[bl++] = 0;
  uint16_t off = 0;
  while (off < bl) {
    uint16_t chunk = (uint16_t)((bl - off) > 200 ? 200 : (bl - off));
    bool last = off + chunk == bl;
    a[0] = last ? 0x00 : 0x10; a[1] = 0xDB; a[2] = 0x3F; a[3] = 0xFF; a[4] = (uint8_t)chunk;
    memcpy(a + 5, body + off, chunk);
    xfr(a, (uint16_t)(5 + chunk));
    if (!last) CHECK(out_len >= 12 && sw_of() == 0x9000, "chain piece accepted");
    off = (uint16_t)(off + chunk);
  }
  CHECK(out_len == 0 && piv_pending() == PIV_OP_CERT, "PUT DATA pending");
  out_len = ccid_resume(true, out);
  CHECK(sw_of() == 0x9000 && store.cert_len == ncl && memcmp(store.cert, newcert, ncl) == 0, "certificate stored");

  /* change PIN, then block it */
  uint8_t cp[5 + 16] = { 0x00, 0x24, 0x00, 0x80, 16, '1', '2', '3', '4', '5', '6', 0xFF, 0xFF,
                         '8', '7', '6', '5', '4', '3', '2', '1' };
  xfr(cp, sizeof(cp));
  CHECK(out_len == 0 && piv_pending() == PIV_OP_PIN, "PIN change waits for the owner");
  out_len = ccid_resume(true, out);
  s = sw_of();
  CHECK(s == 0x9000 && memcmp(store.pin, "87654321", 8) == 0, "PIN changed (%04X)", s);
  uint8_t badnew[5 + 16] = { 0x00, 0x24, 0x00, 0x80, 16, '8', '7', '6', '5', '4', '3', '2', '1',
                             '1', '2', 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };
  s = transact(badnew, sizeof(badnew), data, &dl);
  CHECK(s == 0x6A80, "too short new PIN refused");
  for (int i = 0; i < 3; i++) {
    vl = apdu_verify(a, "000000");
    s = transact(a, vl, data, &dl);
  }
  CHECK(s == 0x6983 && store.tries == 0, "PIN blocked");
  vl = apdu_verify(a, "87654321");
  s = transact(a, vl, data, &dl);
  CHECK(s == 0x6983, "blocked stays blocked");
  CHECK(piv_pin_reset() && store.tries == 3, "device-side PIN reset");

  /* card removed while a sign is pending */
  vl = apdu_verify(a, "123456");
  s = transact(a, vl, data, &dl);
  CHECK(s == 0x9000, "PIN after reset");
  al = apdu_auth(a, h);
  xfr(a, al);
  present = false;
  out_len = ccid_resume(true, out);
  CHECK(out_len == 10 && out[8] == CCID_ERR_ICC_MUTE, "removed during pending");
  ccid_card_removed();
  present = true;
  msg(CCID_PC_POWER_ON, NULL, 0, 0);
  s = transact(st, 4, data, &dl);
  CHECK(s != 0x9000, "PIN forgotten after removal (%04X)", s);

  /* malformed APDUs */
  uint8_t ext[] = { 0x00, 0xCB, 0x3F, 0xFF, 0x00, 0x00, 0x05, 0x5C, 0x03, 0x5F, 0xC1, 0x05 };
  s = transact(ext, sizeof(ext), data, &dl);
  CHECK(s == 0x6700, "extended APDU refused");
  uint8_t badlc[] = { 0x00, 0xCB, 0x3F, 0xFF, 0x09, 0x5C };
  s = transact(badlc, sizeof(badlc), data, &dl);
  CHECK(s == 0x6700, "Lc past the end");
  uint8_t badtlv[] = { 0x00, 0xCB, 0x3F, 0xFF, 0x02, 0x5C, 0x05 };
  s = transact(badtlv, sizeof(badtlv), data, &dl);
  CHECK(s == 0x6A80, "bad TLV");
  uint8_t cla[] = { 0x80, 0xCB, 0x3F, 0xFF };
  s = transact(cla, 4, data, &dl);
  CHECK(s == 0x6E00, "CLA");
  uint8_t ins[] = { 0x00, 0xFD, 0x00, 0x00 };
  s = transact(ins, 4, data, &dl);
  CHECK(s == 0x6D00, "unknown INS");
  uint8_t mgm[] = { 0x00, 0x87, 0x03, 0x9B, 0x04, 0x7C, 0x02, 0x80, 0x00 };
  s = transact(mgm, sizeof(mgm), data, &dl);
  CHECK(s == 0x6A86, "no management key");

  /* the counter is written before the compare: a failed write = no compare */
  vl = apdu_verify(a, "123456");
  fail_saves = true;
  s = transact(a, vl, data, &dl);
  fail_saves = false;
  CHECK(s == 0x6581, "flash failure: no compare (%04X)", s);
  s = transact(st, 4, data, &dl);
  CHECK(s != 0x9000, "not verified after a failed counter write (%04X)", s);
  uint8_t gr[] = { 0x00, 0xC0, 0x00, 0x00, 0x00 };
  s = transact(gr, sizeof(gr), data, &dl);
  CHECK(s == 0x6985, "GET RESPONSE without data");
}

/* Random messages: no crash, no out-of-bounds (run with ASan/UBSan). */
static void test_fuzz(unsigned iters)
{
  srand(1234);
  ccid_init();
  present = true;
  uint8_t m[CCID_MSG_MAX + 8];
  static const uint8_t types[] = { 0x61, 0x62, 0x63, 0x65, 0x6B, 0x6C, 0x6D, 0x6F, 0x6F, 0x6F, 0x6F, 0x72 };
  static const uint8_t inss[] = { 0xA4, 0xCB, 0x20, 0x24, 0x47, 0xDB, 0x87, 0xC0, 0x00 };
  int approved_signs = 0;
  int sc_start = sign_calls;
  for (unsigned i = 0; i < iters; i++) {
    uint16_t dlen = (uint16_t)(rand() % 270);
    for (uint16_t k = 0; k < sizeof(m); k++) m[k] = (uint8_t)rand();
    m[0] = types[rand() % sizeof(types)];
    if (rand() % 8) { m[1] = (uint8_t)dlen; m[2] = (uint8_t)(dlen >> 8); m[3] = m[4] = 0; }
    if (rand() % 8) m[5] = 0;
    if (m[0] == 0x6F && dlen >= 4) {
      m[CCID_HDR] = (rand() % 4) ? 0x00 : 0x10;
      m[CCID_HDR + 1] = inss[rand() % sizeof(inss)];
      if (dlen > 5 && rand() % 2) m[CCID_HDR + 4] = (uint8_t)(dlen - 5);
      if (rand() % 3 == 0 && dlen > 7) { m[CCID_HDR + 5] = 0x5C; m[CCID_HDR + 6] = 3; m[CCID_HDR + 7] = 0x5F; }
    }
    uint16_t n = ccid_handle(m, (uint16_t)(CCID_HDR + dlen), out);
    CHECK(n <= CCID_MSG_MAX, "answer too long");
    if (n >= 8 && stored && store.has_key) {
      for (uint16_t k = 0; k + 8 <= n; k++) CHECK(memcmp(out + k, store_d, 8) != 0, "scalar bytes in an answer");
    }
    if (ccid_busy()) {
      if (rand() % 2) ccid_time_extension(out);
      if (rand() % 5 == 0) {
        n = ccid_cancel(out);
        CHECK(n == CCID_HDR && out[8] == CCID_ERR_ABORTED, "cancel answer");
      } else {
        bool allow = rand() % 2;
        bool sign = piv_pending() == PIV_OP_SIGN;
        int before = sign_calls;
        n = ccid_resume(allow, out);
        if (allow && sign) approved_signs++;
        else CHECK(sign_calls == before, "signature without approval");
        CHECK(n >= CCID_HDR && n <= CCID_MSG_MAX, "resume answer");
      }
    }
    if (rand() % 500 == 0) { present = !present; if (!present) ccid_card_removed(); }
    if (rand() % 300 == 0) { piv_pin_reset(); present = true; }
  }
  /* key generation signs its certificate: only approved SIGN ops + certs may sign */
  CHECK(sign_calls - sc_start >= approved_signs, "sign count");
}

int main(void)
{
  test_der();
  test_ccid_basics();
  test_piv_flow();
  test_fuzz(200000);
  printf("test_ccid: %s (%d failures)\n", fails ? "FAILED" : "ok", fails);
  return fails ? 1 : 0;
}
