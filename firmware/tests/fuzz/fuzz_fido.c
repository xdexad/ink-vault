/* Fuzz target: the kernel's CTAP2 authenticator (app/fido/fido_auth.c + cbor.c) with stubs.
 *
 * Every input picks one of a few valid requests (built with the CBOR writer) and mutates it: byte
 * overwrites, a cut, and the owner's answer. Before it, a passkey is made and used, so the passkey
 * paths (entry search, getNextAssertion) run too. Checks: ASan / UBSan, the answer length, an OK answer is
 * well-formed CBOR, nothing is signed while locked, nothing is stored without the owner's allowed hold. */
#include <stdio.h>
#include <stdlib.h>

#include "fido_stubs.h"
#include "../../inkvault_cmake/app/fido/cbor.c"
#include "../../inkvault_cmake/app/fido/fido_auth.c"

static bool unlocked = true, owner_ok;
static uint32_t tick;

#define MAX_E 12
static struct { bool used; uint8_t type; struct { uint8_t tag; uint16_t len; uint8_t v[130]; } f[6]; int nf; } ent[MAX_E + 1];

static void fail(const char *why)
{
  fprintf(stderr, "FIDO FUZZ FAIL: %s\n", why);
  abort();
}

bool crypto_random(void *buf, size_t len) { memset(buf, 0x5A, len); ((uint8_t *)buf)[0] ^= (uint8_t)tick++; return true; }
static void mix(const void *d, size_t n, uint8_t out[32], uint32_t seed)
{
  uint32_t h = 2166136261u ^ seed;
  for (int k = 0; k < 32; k++) {
    for (size_t i = 0; i < n; i++) h = (h ^ ((const uint8_t *)d)[i]) * 16777619u;
    h = (h ^ (uint32_t)k) * 16777619u;
    out[k] = (uint8_t)(h >> 13);
  }
}
bool crypto_sha256(const void *data, size_t len, uint8_t out[32]) { mix(data, len, out, 1); return true; }
bool crypto_hmac_sha256(const void *key, size_t kl, const void *data, size_t len, uint8_t out[32])
{
  uint8_t a[32];
  mix(key, kl, a, 2);
  mix(data, len, out, (uint32_t)a[0] | (uint32_t)a[1] << 8);
  for (int i = 0; i < 32; i++) out[i] ^= a[i];
  return true;
}
bool crypto_dhuk_ecb(const void *in, void *out, size_t len) { memcpy(out, in, len); ((uint8_t *)out)[0] ^= 0x33; return true; }
void crypto_wipe(void *p, size_t n) { memset(p, 0, n); }
bool crypto_equal(const void *a, const void *b, size_t n) { return memcmp(a, b, n) == 0; }
bool ecc_p256_priv_ok(const uint8_t d[32]) { return d[0] != 0xFFu; }
bool ecc_p256_pub_from(const uint8_t d[32], uint8_t pub[65]) { pub[0] = 4; memcpy(pub + 1, d, 32); memcpy(pub + 33, d, 32); return true; }
bool ecc_p256_sign(const uint8_t d[32], const uint8_t *pub, const uint8_t h[32], uint8_t r[32], uint8_t s[32])
{
  (void)pub;
  if (!unlocked) fail("signed while locked");
  for (int i = 0; i < 32; i++) { r[i] = h[i]; s[i] = (uint8_t)(d[i] ^ h[i]); }
  return true;
}
vault_state_t vault_state(void) { return unlocked ? VAULT_UNLOCKED : VAULT_LOCKED; }
const uint8_t *vault_key(void) { static const uint8_t k[32] = { 1, 2, 3 }; return unlocked ? k : NULL; }
bool vlog_exists(uint16_t id, uint8_t *type, uint16_t *len)
{
  if (id == 0 || id > MAX_E || !ent[id].used) return false;
  if (type) *type = ent[id].type;
  if (len) *len = 100;
  return true;
}
uint16_t vlog_next(uint16_t after)
{
  for (uint16_t i = (uint16_t)(after + 1); i <= MAX_E; i++) if (ent[i].used) return i;
  return 0;
}
vlog_result_t entry_field(uint16_t id, entry_field_t tag, void *out, uint16_t max, uint16_t *len)
{
  *len = 0;
  if (!vlog_exists(id, NULL, NULL)) return VLOG_ERR_NOT_FOUND;
  for (int i = 0; i < ent[id].nf; i++) {
    if (ent[id].f[i].tag != tag) continue;
    if (ent[id].f[i].len > max) return VLOG_ERR_TOO_BIG;
    memcpy(out, ent[id].f[i].v, ent[id].f[i].len);
    *len = ent[id].f[i].len;
    return VLOG_OK;
  }
  return VLOG_OK;
}
vlog_result_t entry_write(uint16_t *id, entry_type_t type, const entry_field_desc_t *f, uint32_t n)
{
  if (!owner_ok) fail("stored without the owner's hold");
  if (!unlocked) fail("stored while locked");
  uint16_t i = *id;
  if (i == 0) for (i = 1; i <= MAX_E && ent[i].used; i++) {}
  if (i > MAX_E) return VLOG_ERR_IDS;
  if (n > 6) fail("too many fields");
  ent[i].used = true;
  ent[i].type = (uint8_t)type;
  ent[i].nf = (int)n;
  for (uint32_t k = 0; k < n; k++) {
    if (f[k].len > sizeof(ent[i].f[k].v)) fail("field too long");
    ent[i].f[k].tag = f[k].tag;
    ent[i].f[k].len = f[k].len;
    memcpy(ent[i].f[k].v, f[k].data, f[k].len);
  }
  *id = i;
  return VLOG_OK;
}
bool kconfirm_take(kc_op_t op, uint32_t arg) { (void)op; (void)arg; return true; }
bool kernel_serving(const void *fn) { (void)fn; return false; }
uint32_t HAL_GetTick(void) { return tick; }

static uint8_t req[FIDO_MSG_MAX + 64], rsp[FIDO_MSG_MAX];
static unsigned long n_ok, n_err, n_pend, n_signed_ok;

static uint16_t build(int which, uint8_t *b)
{
  cbw_t w;
  static const uint8_t cdh[32] = { 9 };
  uint8_t cid[FIDO_CRED_ID_LEN] = { 1 };
  b[0] = which < 2 ? 0x01 : which < 4 ? 0x02 : which == 4 ? 0x08 : which == 5 ? 0x04 : 0x0B;
  cbw_init(&w, b + 1, FIDO_MSG_MAX);
  if (b[0] == 0x01) {
    cbw_map(&w, which == 0 ? 5 : 6);
    cbw_int(&w, 1); cbw_bytes(&w, cdh, 32);
    cbw_int(&w, 2); cbw_map(&w, 2); cbw_str(&w, "id"); cbw_str(&w, "fuzz.example"); cbw_str(&w, "name"); cbw_str(&w, "Fuzz");
    cbw_int(&w, 3); cbw_map(&w, 3); cbw_str(&w, "id"); cbw_bytes(&w, "user-x", 6); cbw_str(&w, "name"); cbw_str(&w, "vix");
    cbw_str(&w, "displayName"); cbw_str(&w, "Vix \xc3\xa9");
    cbw_int(&w, 4); cbw_array(&w, 2);
    cbw_map(&w, 2); cbw_str(&w, "alg"); cbw_int(&w, -8); cbw_str(&w, "type"); cbw_str(&w, "public-key");
    cbw_map(&w, 2); cbw_str(&w, "alg"); cbw_int(&w, -7); cbw_str(&w, "type"); cbw_str(&w, "public-key");
    if (which == 1) {
      cbw_int(&w, 5); cbw_array(&w, 1); cbw_map(&w, 2); cbw_str(&w, "id"); cbw_bytes(&w, cid, sizeof(cid));
      cbw_str(&w, "type"); cbw_str(&w, "public-key");
    }
    cbw_int(&w, 7); cbw_map(&w, 1); cbw_str(&w, "rk"); cbw_bool(&w, true);
  } else if (b[0] == 0x02) {
    cbw_map(&w, which == 2 ? 3 : 2);
    cbw_int(&w, 1); cbw_str(&w, "fuzz.example");
    cbw_int(&w, 2); cbw_bytes(&w, cdh, 32);
    if (which == 2) {
      cbw_int(&w, 3); cbw_array(&w, 2);
      cbw_map(&w, 2); cbw_str(&w, "id"); cbw_bytes(&w, cid, sizeof(cid)); cbw_str(&w, "type"); cbw_str(&w, "public-key");
      cbw_map(&w, 2); cbw_str(&w, "id"); cbw_bytes(&w, "x", 1); cbw_str(&w, "type"); cbw_str(&w, "other");
    }
  }
  return (uint16_t)(w.n + 1u);
}

static void check_answer(uint16_t n)
{
  if (n == 0 || n > FIDO_MSG_MAX) fail("answer length");
  if (rsp[0] == CTAP2_OK) n_ok++;
  else n_err++;
  if (rsp[0] == CTAP2_OK && n > 100) n_signed_ok++;
  if (rsp[0] == CTAP2_OK && n > 1) {
    cbr_t r;
    cbr_init(&r, rsp + 1, (uint16_t)(n - 1));
    if (!cbr_skip(&r) || r.pos != n - 1) fail("OK answer is not one CBOR item");
  }
}

static void run(uint16_t len, uint8_t answer)
{
  uint16_t n = 0;
  owner_ok = false;
  if (fido_request(req, len, rsp, &n) == FIDO_PENDING) {
    fido_pending_t p;
    n_pend++;
    if (!fido_pending(&p) || p.seq == 0) fail("pending without a request");
    if (answer & 1) fido_cancel();
    else {
      owner_ok = (answer & 2) != 0;
      fido_resume(owner_ok, rsp, &n);
      check_answer(n);
    }
  } else {
    check_answer(n);
  }
  owner_ok = false;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  memset(ent, 0, sizeof(ent));
  fido_cancel();
  unlocked = true;
  tick = 1;
  run(build(0, req), 2);                              /* a passkey, used twice: the passkey paths are warm */
  run(build(0, req), 2);
  run(build(3, req), 2);
  run(build(4, req), 0);
  if (size < 2) return 0;
  uint16_t len = build(data[0] % 7, req);
  uint8_t answer = data[1];
  unlocked = (answer & 4) == 0;
  size_t i = 2;
  if (i < size && (data[i] & 0x80)) {                 /* cut */
    len = (uint16_t)(1u + data[i] % len);
    i++;
  }
  for (; i + 1 < size; i += 2) {                      /* overwrite / grow */
    uint16_t at = (uint16_t)(1u + data[i] % (len + 8u));
    if (at >= sizeof(req)) continue;
    req[at] = data[i + 1];
    if (at >= len) len = (uint16_t)(at + 1u);
  }
  if (len > FIDO_MSG_MAX) len = FIDO_MSG_MAX;
  run(len, answer);
  run(build(4, req), answer);                         /* getNextAssertion after whatever happened */
  return 0;
}

void fuzz_report(void)
{
  printf("fuzz_fido: answers OK %lu (with a credential or signature %lu), errors %lu, owner prompts %lu\n",
         n_ok, n_signed_ok, n_err, n_pend);
}
