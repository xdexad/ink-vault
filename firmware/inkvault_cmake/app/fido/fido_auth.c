/* FIDO2 / CTAP2 authenticator (kernel), see fido_auth.h. */
#include "fido_auth.h"

#include <string.h>

#include "cbor.h"
#include "crypto.h"
#include "ecc_p256.h"
#include "entries.h"
#include "kconfirm.h"
#include "kernel.h"
#include "main.h"
#include "vault.h"
#include "vlog.h"

#define CMD_MAKE_CREDENTIAL   0x01u
#define CMD_GET_ASSERTION     0x02u
#define CMD_GET_INFO          0x04u
#define CMD_CLIENT_PIN        0x06u
#define CMD_RESET             0x07u
#define CMD_GET_NEXT          0x08u
#define CMD_SELECTION         0x0Bu

#define FLAG_UP   0x01u
#define FLAG_UV   0x04u
#define FLAG_AT   0x40u

#define RP_MAX        128u     /* longest relying-party id accepted */
#define USER_ID_MAX   64u
#define NAME_MAX      64u      /* user names are cut here (CTAP2 allows 64 bytes) */
#define MATCH_MAX     8u       /* passkeys of one site offered in one login */
#define NEXT_MS       30000u   /* getNextAssertion follows within this time */
#define LIST_MAX      16u      /* credentials looked at in an allow / exclude list */

#define CID_VERSION   0x01u
#define CID_RESIDENT  0x01u

/* AAGUID of InkVault (random, fixed): identifies the model, not the device. */
static const uint8_t aaguid[16] = { 0x7a, 0x1e, 0x3c, 0x59, 0x0b, 0x8d, 0x4f, 0x62,
                                    0x9e, 0x15, 0xc4, 0x27, 0xd0, 0x6b, 0x83, 0xf1 };

/* The request waiting for the owner, and the login's further passkeys (getNextAssertion). */
static struct {
  uint8_t op;
  bool resident, up, rk_hit;
  uint32_t seq;
  uint8_t cdh[32];
  uint8_t rp_hash[32];
  char rp[RP_MAX + 1u];
  uint8_t user_id[USER_ID_MAX];
  uint8_t user_id_len;
  char user[NAME_MAX + 1u];
  char display[NAME_MAX + 1u];
  uint8_t cid[FIDO_CRED_ID_LEN];   /* login with an allow list: the credential found */
  uint16_t ids[MATCH_MAX];          /* login without a list: passkey entries */
  uint8_t nids;
} st;

static struct {
  bool on;
  uint8_t cdh[32], rp_hash[32];
  uint16_t ids[MATCH_MAX];
  uint8_t n, next;
  uint8_t flags;
  uint32_t t0;
} nxt;

static uint32_t seq_ctr;

/* ------------------------------------------------------------------ */
/* keys                                                                */

static bool master_key(uint8_t m[32])
{
  static const char label[] = "inkvault-fido-m1inkvault-fido-m2";
  _Static_assert(sizeof(label) - 1u == 32u, "two AES blocks");
  _Alignas(4) uint8_t in[32], k[32];
  const uint8_t *vk = vault_key();
  if (vk == NULL) return false;
  memcpy(in, label, sizeof(in));
  bool ok = crypto_dhuk_ecb(in, k, sizeof(k)) && crypto_hmac_sha256(vk, VAULT_KEY_LEN, k, sizeof(k), m);
  crypto_wipe(k, sizeof(k));
  return ok;
}

static bool cid_mac(const uint8_t m[32], const uint8_t rp_hash[32], const uint8_t *cid, uint8_t tag[32])
{
  uint8_t buf[4 + 32 + 34];
  memcpy(buf, "IVid", 4);
  memcpy(buf + 4, rp_hash, 32);
  memcpy(buf + 36, cid, 34);                       /* version, flags, nonce */
  return crypto_hmac_sha256(m, 32, buf, sizeof(buf), tag);
}

static bool cred_key(const uint8_t m[32], const uint8_t rp_hash[32], const uint8_t nonce[32], uint8_t d[32])
{
  uint8_t buf[5 + 32 + 32];
  memcpy(buf, "IVkey", 5);
  memcpy(buf + 5, rp_hash, 32);
  memcpy(buf + 37, nonce, 32);
  return crypto_hmac_sha256(m, 32, buf, sizeof(buf), d) && ecc_p256_priv_ok(d);
}

/* A credential id of ours for this site? */
static bool cid_valid(const uint8_t m[32], const uint8_t rp_hash[32], const uint8_t *cid, uint16_t len)
{
  uint8_t tag[32];
  if (len != FIDO_CRED_ID_LEN || cid[0] != CID_VERSION) return false;
  bool ok = cid_mac(m, rp_hash, cid, tag) && crypto_equal(tag, cid + 34, 16);
  crypto_wipe(tag, sizeof(tag));
  return ok;
}

/* New credential id; d and pub of its key. */
static bool cid_new(const uint8_t m[32], const uint8_t rp_hash[32], bool resident, uint8_t cid[FIDO_CRED_ID_LEN],
                    uint8_t d[32], uint8_t pub[ECC_P256_PUB])
{
  uint8_t tag[32];
  cid[0] = CID_VERSION;
  cid[1] = resident ? CID_RESIDENT : 0u;
  for (int tries = 0; tries < 4; tries++) {
    if (!crypto_random(cid + 2, 32)) return false;
    if (!cred_key(m, rp_hash, cid + 2, d)) continue;   /* >= n: about 2^-32, take another nonce */
    if (!ecc_p256_pub_from(d, pub) || !cid_mac(m, rp_hash, cid, tag)) break;
    memcpy(cid + 34, tag, 16);
    crypto_wipe(tag, sizeof(tag));
    return true;
  }
  crypto_wipe(d, 32);
  return false;
}

/* ECDSA (r, s) -> DER into out (at most 72 bytes); returns the length. */
static uint16_t der_sig(const uint8_t r[32], const uint8_t s[32], uint8_t *out)
{
  uint16_t n = 2;
  const uint8_t *v[2] = { r, s };
  for (int k = 0; k < 2; k++) {
    uint16_t skip = 0;
    while (skip < 31u && v[k][skip] == 0u) skip++;
    uint16_t l = (uint16_t)(32u - skip);
    bool pad = (v[k][skip] & 0x80u) != 0u;
    out[n++] = 0x02u;
    out[n++] = (uint8_t)(l + (pad ? 1u : 0u));
    if (pad) out[n++] = 0u;
    memcpy(out + n, v[k] + skip, l);
    n = (uint16_t)(n + l);
  }
  out[0] = 0x30u;
  out[1] = (uint8_t)(n - 2u);
  return n;
}

/* SHA-256(authData || clientDataHash) signed with d -> DER. */
static uint16_t sign(const uint8_t d[32], const uint8_t *pub, const uint8_t *ad, uint16_t ad_len,
                     const uint8_t cdh[32], uint8_t der[72])
{
  uint8_t buf[256], h[32], r[32], s[32];
  if (ad_len > sizeof(buf) - 32u) return 0;
  memcpy(buf, ad, ad_len);
  memcpy(buf + ad_len, cdh, 32);
  uint16_t n = 0;
  if (crypto_sha256(buf, (size_t)ad_len + 32u, h) && ecc_p256_sign(d, pub, h, r, s)) n = der_sig(r, s, der);
  crypto_wipe(r, sizeof(r));
  crypto_wipe(s, sizeof(s));
  return n;
}

/* ------------------------------------------------------------------ */
/* passkeys in the vault                                               */

static bool is_passkey(uint16_t id)
{
  uint8_t type = 0;
  return vlog_exists(id, &type, NULL) && type == ENTRY_PASSKEY;
}

static bool field_eq(uint16_t id, entry_field_t tag, const void *want, uint16_t len)
{
  uint8_t buf[RP_MAX];
  uint16_t l = 0;
  return len <= sizeof(buf) && entry_field(id, tag, buf, sizeof(buf), &l) == VLOG_OK && l == len &&
         memcmp(buf, want, len) == 0;
}

uint16_t fido_passkeys(void)
{
  uint16_t n = 0;
  if (vault_key() == NULL) return 0;
  for (uint16_t id = vlog_next(0); id != 0u; id = vlog_next(id)) n = (uint16_t)(n + (is_passkey(id) ? 1u : 0u));
  return n;
}

/* Passkey entries of this site, newest (highest id) first. */
static uint8_t find_site(const char *rp, uint16_t rp_len, uint16_t *ids, uint8_t max)
{
  uint8_t n = 0;
  for (uint16_t id = vlog_next(0); id != 0u; id = vlog_next(id)) {
    if (!is_passkey(id) || !field_eq(id, FIELD_FIDO_RP, rp, rp_len)) continue;
    if (n < max) ids[n++] = id;
    else {                                          /* keep the newest */
      memmove(ids, ids + 1, (size_t)(max - 1u) * sizeof(ids[0]));
      ids[max - 1u] = id;
    }
  }
  for (uint8_t i = 0; i < n / 2u; i++) {
    uint16_t t = ids[i];
    ids[i] = ids[n - 1u - i];
    ids[n - 1u - i] = t;
  }
  return n;
}

/* The passkey of this site and user handle (replaced by a new one), or 0. */
static uint16_t find_user(const char *rp, uint16_t rp_len, const uint8_t *uid, uint8_t uid_len)
{
  for (uint16_t id = vlog_next(0); id != 0u; id = vlog_next(id)) {
    if (is_passkey(id) && field_eq(id, FIELD_FIDO_RP, rp, rp_len) && field_eq(id, FIELD_FIDO_UID, uid, uid_len)) {
      return id;
    }
  }
  return 0;
}

/* ------------------------------------------------------------------ */
/* responses                                                           */

static uint16_t status_only(uint8_t *rsp, uint8_t status)
{
  rsp[0] = status;
  return 1;
}

static uint16_t get_info(uint8_t *rsp)
{
  cbw_t w;
  rsp[0] = CTAP2_OK;
  cbw_init(&w, rsp + 1, FIDO_MSG_MAX - 1u);
  cbw_map(&w, 9);
  cbw_int(&w, 1);                                   /* versions */
  cbw_array(&w, 1);
  cbw_str(&w, "FIDO_2_0");
  cbw_int(&w, 3);                                   /* aaguid */
  cbw_bytes(&w, aaguid, sizeof(aaguid));
  cbw_int(&w, 4);                                   /* options (canonical order) */
  cbw_map(&w, 4);
  cbw_str(&w, "rk");   cbw_bool(&w, true);
  cbw_str(&w, "up");   cbw_bool(&w, true);
  cbw_str(&w, "uv");   cbw_bool(&w, true);          /* built in: the vault unlocked with the device PIN */
  cbw_str(&w, "plat"); cbw_bool(&w, false);
  cbw_int(&w, 5);                                   /* maxMsgSize */
  cbw_int(&w, (int32_t)FIDO_MSG_MAX);
  cbw_int(&w, 7);                                   /* maxCredentialCountInList */
  cbw_int(&w, (int32_t)LIST_MAX);
  cbw_int(&w, 8);                                   /* maxCredentialIdLength */
  cbw_int(&w, (int32_t)FIDO_CRED_ID_LEN);
  cbw_int(&w, 9);                                   /* transports */
  cbw_array(&w, 1);
  cbw_str(&w, "usb");
  cbw_int(&w, 10);                                  /* algorithms */
  cbw_array(&w, 1);
  cbw_map(&w, 2);
  cbw_str(&w, "alg");  cbw_int(&w, -7);
  cbw_str(&w, "type"); cbw_str(&w, "public-key");
  cbw_int(&w, 0x0E);                                /* firmwareVersion */
  cbw_int(&w, 1);
  return w.err ? status_only(rsp, CTAP2_ERR_OTHER) : (uint16_t)(w.n + 1u);
}

/* authData: rpIdHash, flags, counter 0 [, attested credential data]. */
static uint16_t auth_data(uint8_t *out, const uint8_t rp_hash[32], uint8_t flags, const uint8_t *cid,
                          const uint8_t *pub)
{
  memcpy(out, rp_hash, 32);
  out[32] = flags;
  memset(out + 33, 0, 4);
  if (!(flags & FLAG_AT)) return 37;
  uint16_t n = 37;
  memcpy(out + n, aaguid, 16);
  n += 16;
  out[n++] = 0;
  out[n++] = FIDO_CRED_ID_LEN;
  memcpy(out + n, cid, FIDO_CRED_ID_LEN);
  n += FIDO_CRED_ID_LEN;
  static const uint8_t cose_head[] = { 0xA5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20 };
  memcpy(out + n, cose_head, sizeof(cose_head));
  n += sizeof(cose_head);
  memcpy(out + n, pub + 1, 32);
  n += 32;
  out[n++] = 0x22;
  out[n++] = 0x58;
  out[n++] = 0x20;
  memcpy(out + n, pub + 33, 32);
  return (uint16_t)(n + 32u);
}

static uint16_t make_finish(uint8_t *rsp)
{
  uint8_t m[32], d[32], pub[ECC_P256_PUB], cid[FIDO_CRED_ID_LEN], ad[200], der[72];
  uint16_t out = 0;
  if (!master_key(m)) return status_only(rsp, CTAP2_ERR_OPERATION_DENIED);
  if (!cid_new(m, st.rp_hash, st.resident, cid, d, pub)) {
    crypto_wipe(m, sizeof(m));
    return status_only(rsp, CTAP2_ERR_OTHER);
  }
  crypto_wipe(m, sizeof(m));
  uint16_t ad_len = auth_data(ad, st.rp_hash, FLAG_UP | FLAG_UV | FLAG_AT, cid, pub);
  uint16_t sl = sign(d, pub, ad, ad_len, st.cdh, der);
  crypto_wipe(d, sizeof(d));
  if (sl == 0u) return status_only(rsp, CTAP2_ERR_OTHER);
  if (st.resident) {
    uint16_t rl = (uint16_t)strlen(st.rp), id = find_user(st.rp, rl, st.user_id, st.user_id_len);
    const char *name = st.user[0] ? st.user : st.display;
    entry_field_desc_t f[5] = {
      { FIELD_TITLE, rl, st.rp },
      { FIELD_FIDO_RP, rl, st.rp },
      { FIELD_FIDO_UID, st.user_id_len, st.user_id },
      { FIELD_FIDO_CRED, FIDO_CRED_ID_LEN, cid },
      { FIELD_USER, (uint16_t)strlen(name), name },
    };
    uint32_t nf = name[0] ? 5u : 4u;
    vlog_result_t r = entry_write(&id, ENTRY_PASSKEY, f, nf);
    if (r != VLOG_OK) return status_only(rsp, r == VLOG_ERR_FULL || r == VLOG_ERR_IDS ? CTAP2_ERR_KEY_STORE_FULL
                                                                                        : CTAP2_ERR_OTHER);
  }
  cbw_t w;
  rsp[0] = CTAP2_OK;
  cbw_init(&w, rsp + 1, FIDO_MSG_MAX - 1u);
  cbw_map(&w, 3);
  cbw_int(&w, 1);
  cbw_str(&w, "packed");
  cbw_int(&w, 2);
  cbw_bytes(&w, ad, ad_len);
  cbw_int(&w, 3);
  cbw_map(&w, 2);
  cbw_str(&w, "alg"); cbw_int(&w, -7);
  cbw_str(&w, "sig"); cbw_bytes(&w, der, sl);
  out = w.err ? status_only(rsp, CTAP2_ERR_OTHER) : (uint16_t)(w.n + 1u);
  return out;
}

/* One assertion with credential id cid; count > 0 in the first answer of several; user handle if known. */
static uint16_t assertion(uint8_t *rsp, const uint8_t m[32], const uint8_t rp_hash[32], const uint8_t cdh[32],
                          const uint8_t *cid, uint8_t flags, uint16_t entry, uint8_t count)
{
  uint8_t d[32], pub[ECC_P256_PUB], ad[40], der[72], uid[USER_ID_MAX];
  uint16_t uid_len = 0;
  if (!cred_key(m, rp_hash, cid + 2, d)) return status_only(rsp, CTAP2_ERR_OTHER);
  if (!ecc_p256_pub_from(d, pub)) {
    crypto_wipe(d, sizeof(d));
    return status_only(rsp, CTAP2_ERR_OTHER);
  }
  uint16_t ad_len = auth_data(ad, rp_hash, flags, NULL, NULL);
  uint16_t sl = sign(d, pub, ad, ad_len, cdh, der);
  crypto_wipe(d, sizeof(d));
  if (sl == 0u) return status_only(rsp, CTAP2_ERR_OTHER);
  if (entry != 0u && entry_field(entry, FIELD_FIDO_UID, uid, sizeof(uid), &uid_len) != VLOG_OK) uid_len = 0;
  cbw_t w;
  rsp[0] = CTAP2_OK;
  cbw_init(&w, rsp + 1, FIDO_MSG_MAX - 1u);
  cbw_map(&w, 3u + (uid_len ? 1u : 0u) + (count > 1u ? 1u : 0u));
  cbw_int(&w, 1);                                   /* credential */
  cbw_map(&w, 2);
  cbw_str(&w, "id");   cbw_bytes(&w, cid, FIDO_CRED_ID_LEN);
  cbw_str(&w, "type"); cbw_str(&w, "public-key");
  cbw_int(&w, 2);
  cbw_bytes(&w, ad, ad_len);
  cbw_int(&w, 3);
  cbw_bytes(&w, der, sl);
  if (uid_len) {
    cbw_int(&w, 4);                                 /* user: the handle only (no names: nothing to show) */
    cbw_map(&w, 1);
    cbw_str(&w, "id");
    cbw_bytes(&w, uid, uid_len);
  }
  if (count > 1u) {
    cbw_int(&w, 5);                                 /* numberOfCredentials */
    cbw_int(&w, count);
  }
  return w.err ? status_only(rsp, CTAP2_ERR_OTHER) : (uint16_t)(w.n + 1u);
}

static uint16_t entry_cid(uint16_t id, uint8_t cid[FIDO_CRED_ID_LEN])
{
  uint16_t l = 0;
  return entry_field(id, FIELD_FIDO_CRED, cid, FIDO_CRED_ID_LEN, &l) == VLOG_OK ? l : 0u;
}

static uint16_t get_finish(uint8_t *rsp, bool up)
{
  uint8_t m[32], cid[FIDO_CRED_ID_LEN];
  uint8_t flags = (uint8_t)((up ? FLAG_UP : 0u) | FLAG_UV);
  uint16_t n;
  if (!master_key(m)) return status_only(rsp, CTAP2_ERR_OPERATION_DENIED);
  if (st.nids == 0u) {
    n = assertion(rsp, m, st.rp_hash, st.cdh, st.cid, flags, 0, 0);
  } else if (entry_cid(st.ids[0], cid) != FIDO_CRED_ID_LEN || !cid_valid(m, st.rp_hash, cid, FIDO_CRED_ID_LEN)) {
    n = status_only(rsp, CTAP2_ERR_NO_CREDENTIALS);
  } else {
    n = assertion(rsp, m, st.rp_hash, st.cdh, cid, flags, st.ids[0], st.nids);
    if (st.nids > 1u && rsp[0] == CTAP2_OK) {
      nxt.on = true;
      memcpy(nxt.cdh, st.cdh, 32);
      memcpy(nxt.rp_hash, st.rp_hash, 32);
      memcpy(nxt.ids, st.ids, sizeof(nxt.ids));
      nxt.n = st.nids;
      nxt.next = 1;
      nxt.flags = flags;
      nxt.t0 = HAL_GetTick();
    }
  }
  crypto_wipe(m, sizeof(m));
  return n;
}

static uint16_t get_next(uint8_t *rsp)
{
  uint8_t m[32], cid[FIDO_CRED_ID_LEN];
  if (!nxt.on || nxt.next >= nxt.n || HAL_GetTick() - nxt.t0 > NEXT_MS) {
    nxt.on = false;
    return status_only(rsp, CTAP2_ERR_NOT_ALLOWED);
  }
  uint16_t id = nxt.ids[nxt.next++];
  nxt.t0 = HAL_GetTick();
  if (!master_key(m)) return status_only(rsp, CTAP2_ERR_OPERATION_DENIED);
  uint16_t n = (entry_cid(id, cid) == FIDO_CRED_ID_LEN && cid_valid(m, nxt.rp_hash, cid, FIDO_CRED_ID_LEN))
                   ? assertion(rsp, m, nxt.rp_hash, nxt.cdh, cid, nxt.flags, id, 0)
                   : status_only(rsp, CTAP2_ERR_NO_CREDENTIALS);
  crypto_wipe(m, sizeof(m));
  return n;
}

/* ------------------------------------------------------------------ */
/* request parsing                                                     */

/* Text into dst (max characters + NUL): control characters become '?'; ascii: also non-ASCII bytes (the
 * screen's font), else a UTF-8 sequence is never cut. */
static void copy_text(char *dst, uint16_t max, const char *s, uint16_t len, bool ascii)
{
  uint16_t k = len < max ? len : max;
  while (!ascii && k > 0u && k < len && ((uint8_t)s[k] & 0xC0u) == 0x80u) k--;
  for (uint16_t i = 0; i < k; i++) {
    uint8_t c = (uint8_t)s[i];
    dst[i] = (c >= 0x20u && c != 0x7Fu && (c < 0x80u || !ascii)) ? s[i] : '?';
  }
  dst[k] = '\0';
}

/* rp id: printable ASCII only (a domain name), at most RP_MAX. */
static bool rp_set(const char *s, uint16_t len)
{
  if (len == 0u || len > RP_MAX) return false;
  for (uint16_t i = 0; i < len; i++) {
    if (s[i] <= 0x20 || s[i] >= 0x7F) return false;
  }
  memcpy(st.rp, s, len);
  st.rp[len] = '\0';
  return crypto_sha256(st.rp, len, st.rp_hash);
}

/* {"id": ..., "type": "public-key"} of a credential descriptor; *id NULL if it is not a public key. */
static bool descriptor(cbr_t *r, const uint8_t **id, uint16_t *id_len)
{
  uint32_t n;
  bool pk = false;
  *id = NULL;
  *id_len = 0;
  const uint8_t *v = NULL;
  uint16_t vl = 0;
  if (!cbr_map(r, &n)) return false;
  for (uint32_t i = 0; i < n; i++) {
    const char *k, *t;
    uint16_t kl, tl;
    if (!cbr_text(r, &k, &kl)) return false;
    if (cbr_text_is(k, kl, "id")) {
      if (!cbr_bytes(r, &v, &vl)) return false;
    } else if (cbr_text_is(k, kl, "type")) {
      if (!cbr_text(r, &t, &tl)) return false;
      pk = cbr_text_is(t, tl, "public-key");
    } else if (!cbr_skip(r)) {
      return false;
    }
  }
  if (v == NULL) return false;
  if (pk) {
    *id = v;
    *id_len = vl;
  }
  return true;
}

/* options map: rk, up, uv (absent leaves the value). */
static bool options(cbr_t *r, bool *rk, bool *up, bool *uv, bool *rk_seen)
{
  uint32_t n;
  if (!cbr_map(r, &n)) return false;
  for (uint32_t i = 0; i < n; i++) {
    const char *k;
    uint16_t kl;
    bool v;
    if (!cbr_text(r, &k, &kl)) return false;
    if (cbr_peek(r) != CBOR_SIMPLE) {
      if (!cbr_skip(r)) return false;
      continue;
    }
    if (!cbr_bool(r, &v)) return false;
    if (cbr_text_is(k, kl, "rk")) { *rk = v; *rk_seen = true; }
    else if (cbr_text_is(k, kl, "up")) *up = v;
    else if (cbr_text_is(k, kl, "uv")) *uv = v;
  }
  return true;
}

static uint8_t cbor_status(const cbr_t *r)
{
  return r->err ? CTAP2_ERR_INVALID_CBOR : CTAP2_OK;
}

static fido_status_t pend(uint8_t op)
{
  st.op = op;
  st.seq = ++seq_ctr;
  return FIDO_PENDING;
}

static fido_status_t make_credential(const uint8_t *p, uint16_t len, uint8_t *rsp, uint16_t *rsp_len)
{
  cbr_t r, ex;
  uint32_t n;
  bool have_cdh = false, have_rp = false, have_user = false, es256 = false, rk = false, up = true, uv = false,
       seen = false, have_pin = false, have_ex = false;
  uint16_t pin_len = 0;
  memset(&st, 0, sizeof(st));
  cbr_init(&r, p, len);
  cbr_init(&ex, NULL, 0);
  if (!cbr_map(&r, &n)) goto bad;
  for (uint32_t i = 0; i < n; i++) {
    int32_t key;
    if (!cbr_int(&r, &key)) goto bad;
    if (key == 1) {                                 /* clientDataHash */
      const uint8_t *v;
      uint16_t l;
      if (!cbr_bytes(&r, &v, &l)) goto bad;
      if (l != 32u) { *rsp_len = status_only(rsp, CTAP1_ERR_INVALID_LENGTH); return FIDO_DONE; }
      memcpy(st.cdh, v, 32);
      have_cdh = true;
    } else if (key == 2) {                          /* rp */
      uint32_t m;
      if (!cbr_map(&r, &m)) goto bad;
      for (uint32_t j = 0; j < m; j++) {
        const char *k, *v;
        uint16_t kl, vl;
        if (!cbr_text(&r, &k, &kl)) goto bad;
        if (cbr_text_is(k, kl, "id")) {
          if (!cbr_text(&r, &v, &vl)) goto bad;
          if (!rp_set(v, vl)) { *rsp_len = status_only(rsp, CTAP1_ERR_INVALID_PARAMETER); return FIDO_DONE; }
          have_rp = true;
        } else if (!cbr_skip(&r)) goto bad;
      }
    } else if (key == 3) {                          /* user */
      uint32_t m;
      if (!cbr_map(&r, &m)) goto bad;
      for (uint32_t j = 0; j < m; j++) {
        const char *k, *v;
        const uint8_t *b;
        uint16_t kl, vl;
        if (!cbr_text(&r, &k, &kl)) goto bad;
        if (cbr_text_is(k, kl, "id")) {
          if (!cbr_bytes(&r, &b, &vl)) goto bad;
          if (vl == 0u || vl > USER_ID_MAX) { *rsp_len = status_only(rsp, CTAP1_ERR_INVALID_LENGTH); return FIDO_DONE; }
          memcpy(st.user_id, b, vl);
          st.user_id_len = (uint8_t)vl;
          have_user = true;
        } else if (cbr_text_is(k, kl, "name") && cbr_peek(&r) == CBOR_TEXT) {
          if (!cbr_text(&r, &v, &vl)) goto bad;
          copy_text(st.user, NAME_MAX, v, vl, false);
        } else if (cbr_text_is(k, kl, "displayName") && cbr_peek(&r) == CBOR_TEXT) {
          if (!cbr_text(&r, &v, &vl)) goto bad;
          copy_text(st.display, NAME_MAX, v, vl, false);
        } else if (!cbr_skip(&r)) goto bad;
      }
    } else if (key == 4) {                          /* pubKeyCredParams */
      uint32_t m;
      if (!cbr_array(&r, &m)) goto bad;
      for (uint32_t j = 0; j < m; j++) {
        uint32_t q;
        int32_t alg = 0;
        bool pk = false, have_alg = false;
        if (!cbr_map(&r, &q)) goto bad;
        for (uint32_t k2 = 0; k2 < q; k2++) {
          const char *k, *t;
          uint16_t kl, tl;
          if (!cbr_text(&r, &k, &kl)) goto bad;
          if (cbr_text_is(k, kl, "alg") && (cbr_peek(&r) == CBOR_UINT || cbr_peek(&r) == CBOR_NEG)) {
            if (!cbr_int(&r, &alg)) goto bad;
            have_alg = true;
          } else if (cbr_text_is(k, kl, "type") && cbr_peek(&r) == CBOR_TEXT) {
            if (!cbr_text(&r, &t, &tl)) goto bad;
            pk = cbr_text_is(t, tl, "public-key");
          } else if (!cbr_skip(&r)) goto bad;
        }
        if (pk && have_alg && alg == -7) es256 = true;
      }
    } else if (key == 5) {                          /* excludeList: checked below, once the rp is known */
      ex = r;
      have_ex = true;
      if (!cbr_skip(&r)) goto bad;
    } else if (key == 7) {
      if (!options(&r, &rk, &up, &uv, &seen)) goto bad;
    } else if (key == 8) {                          /* pinUvAuthParam */
      const uint8_t *v;
      if (!cbr_bytes(&r, &v, &pin_len)) goto bad;
      have_pin = true;
    } else if (!cbr_skip(&r)) {                     /* extensions (6), pinUvAuthProtocol (9), ... */
      goto bad;
    }
  }
  if (!have_cdh || !have_rp || !have_user) { *rsp_len = status_only(rsp, CTAP2_ERR_MISSING_PARAMETER); return FIDO_DONE; }
  if (have_pin && pin_len == 0u) return pend(FIDO_OP_PROBE);
  if (have_pin) { *rsp_len = status_only(rsp, CTAP1_ERR_INVALID_PARAMETER); return FIDO_DONE; }
  if (!es256) { *rsp_len = status_only(rsp, CTAP2_ERR_UNSUPPORTED_ALGORITHM); return FIDO_DONE; }
  if (!up) { *rsp_len = status_only(rsp, CTAP2_ERR_INVALID_OPTION); return FIDO_DONE; }
  if (vault_state() != VAULT_UNLOCKED) { *rsp_len = status_only(rsp, CTAP2_ERR_OPERATION_DENIED); return FIDO_DONE; }
  (void)uv;                                         /* always verified: the vault is unlocked */
  if (have_ex) {
    uint8_t m[32];
    uint32_t cnt;
    bool hit = false;
    if (!cbr_array(&ex, &cnt)) goto bad;
    if (!master_key(m)) { *rsp_len = status_only(rsp, CTAP2_ERR_OPERATION_DENIED); return FIDO_DONE; }
    for (uint32_t j = 0; j < cnt && !ex.err; j++) {
      const uint8_t *id;
      uint16_t il;
      if (!descriptor(&ex, &id, &il)) break;
      if (id != NULL && j < LIST_MAX && cid_valid(m, st.rp_hash, id, il)) hit = true;
    }
    crypto_wipe(m, sizeof(m));
    if (ex.err) goto bad;
    if (hit) return pend(FIDO_OP_EXCLUDED);
  }
  st.resident = rk;
  if (st.user[0] == '\0') memcpy(st.user, st.display, sizeof(st.user));
  return pend(FIDO_OP_MAKE);
bad:
  *rsp_len = status_only(rsp, cbor_status(&r) == CTAP2_OK && !ex.err ? CTAP2_ERR_CBOR_UNEXPECTED_TYPE
                                                                       : CTAP2_ERR_INVALID_CBOR);
  return FIDO_DONE;
}

static fido_status_t get_assertion(const uint8_t *p, uint16_t len, uint8_t *rsp, uint16_t *rsp_len)
{
  cbr_t r, al;
  uint32_t n;
  bool have_cdh = false, have_rp = false, have_al = false, rk = false, up = true, uv = false, rk_seen = false,
       have_pin = false;
  uint16_t pin_len = 0;
  memset(&st, 0, sizeof(st));
  nxt.on = false;
  cbr_init(&r, p, len);
  cbr_init(&al, NULL, 0);
  if (!cbr_map(&r, &n)) goto bad;
  for (uint32_t i = 0; i < n; i++) {
    int32_t key;
    if (!cbr_int(&r, &key)) goto bad;
    if (key == 1) {
      const char *v;
      uint16_t vl;
      if (!cbr_text(&r, &v, &vl)) goto bad;
      if (!rp_set(v, vl)) { *rsp_len = status_only(rsp, CTAP1_ERR_INVALID_PARAMETER); return FIDO_DONE; }
      have_rp = true;
    } else if (key == 2) {
      const uint8_t *v;
      uint16_t l;
      if (!cbr_bytes(&r, &v, &l)) goto bad;
      if (l != 32u) { *rsp_len = status_only(rsp, CTAP1_ERR_INVALID_LENGTH); return FIDO_DONE; }
      memcpy(st.cdh, v, 32);
      have_cdh = true;
    } else if (key == 3) {
      al = r;
      have_al = true;
      if (!cbr_skip(&r)) goto bad;
    } else if (key == 5) {
      if (!options(&r, &rk, &up, &uv, &rk_seen)) goto bad;
    } else if (key == 6) {
      const uint8_t *v;
      if (!cbr_bytes(&r, &v, &pin_len)) goto bad;
      have_pin = true;
    } else if (!cbr_skip(&r)) {
      goto bad;
    }
  }
  if (!have_cdh || !have_rp) { *rsp_len = status_only(rsp, CTAP2_ERR_MISSING_PARAMETER); return FIDO_DONE; }
  if (have_pin && pin_len == 0u) return pend(FIDO_OP_PROBE);
  if (have_pin) { *rsp_len = status_only(rsp, CTAP1_ERR_INVALID_PARAMETER); return FIDO_DONE; }
  if (rk_seen) { *rsp_len = status_only(rsp, CTAP2_ERR_UNSUPPORTED_OPTION); return FIDO_DONE; }
  if (vault_state() != VAULT_UNLOCKED) { *rsp_len = status_only(rsp, CTAP2_ERR_OPERATION_DENIED); return FIDO_DONE; }
  (void)uv;
  st.up = up;
  uint32_t cnt = 0;
  if (have_al) {
    if (!cbr_array(&al, &cnt)) goto bad;
  }
  if (cnt > 0u) {
    uint8_t m[32];
    bool hit = false;
    if (!master_key(m)) { *rsp_len = status_only(rsp, CTAP2_ERR_OPERATION_DENIED); return FIDO_DONE; }
    for (uint32_t j = 0; j < cnt && !al.err; j++) {
      const uint8_t *id;
      uint16_t il;
      if (!descriptor(&al, &id, &il)) break;
      if (!hit && id != NULL && j < LIST_MAX && cid_valid(m, st.rp_hash, id, il)) {
        memcpy(st.cid, id, FIDO_CRED_ID_LEN);
        hit = true;
      }
    }
    crypto_wipe(m, sizeof(m));
    if (al.err) goto bad;
    if (!hit) { *rsp_len = status_only(rsp, CTAP2_ERR_NO_CREDENTIALS); return FIDO_DONE; }
    st.nids = 0;
    if (st.cid[1] & CID_RESIDENT) {                  /* show whose passkey it is */
      uint16_t id = 0;
      for (uint16_t e = vlog_next(0); e != 0u && id == 0u; e = vlog_next(e)) {
        if (is_passkey(e) && field_eq(e, FIELD_FIDO_CRED, st.cid, FIDO_CRED_ID_LEN)) id = e;
      }
      uint16_t l = 0;
      if (id != 0u && entry_field(id, FIELD_USER, st.user, NAME_MAX, &l) == VLOG_OK) st.user[l] = '\0';
    }
  } else {
    st.nids = find_site(st.rp, (uint16_t)strlen(st.rp), st.ids, MATCH_MAX);
    if (st.nids == 0u) { *rsp_len = status_only(rsp, CTAP2_ERR_NO_CREDENTIALS); return FIDO_DONE; }
    uint16_t l = 0;
    if (entry_field(st.ids[0], FIELD_USER, st.user, NAME_MAX, &l) == VLOG_OK) st.user[l] = '\0';
  }
  if (!up) {                                         /* silent check (no presence): answered now, flag UP clear */
    *rsp_len = get_finish(rsp, false);
    st.op = FIDO_OP_NONE;
    return FIDO_DONE;
  }
  return pend(FIDO_OP_GET);
bad:
  *rsp_len = status_only(rsp, cbor_status(&r) == CTAP2_OK && !al.err ? CTAP2_ERR_CBOR_UNEXPECTED_TYPE
                                                                       : CTAP2_ERR_INVALID_CBOR);
  return FIDO_DONE;
}

/* ------------------------------------------------------------------ */
/* kernel calls                                                        */

fido_status_t fido_request(const uint8_t *req, uint16_t len, uint8_t *rsp, uint16_t *rsp_len)
{
  *rsp_len = 0;
  if (len == 0u || len > FIDO_MSG_MAX) {
    *rsp_len = status_only(rsp, CTAP1_ERR_INVALID_LENGTH);
    return FIDO_DONE;
  }
  if (st.op != FIDO_OP_NONE) fido_cancel();          /* a new request replaces a waiting one */
  uint8_t cmd = req[0];
  if (cmd != CMD_GET_NEXT) nxt.on = false;
  switch (cmd) {
    case CMD_GET_INFO:
      *rsp_len = get_info(rsp);
      return FIDO_DONE;
    case CMD_MAKE_CREDENTIAL:
      return make_credential(req + 1, (uint16_t)(len - 1u), rsp, rsp_len);
    case CMD_GET_ASSERTION:
      return get_assertion(req + 1, (uint16_t)(len - 1u), rsp, rsp_len);
    case CMD_GET_NEXT:
      *rsp_len = get_next(rsp);
      return FIDO_DONE;
    case CMD_SELECTION:
      memset(&st, 0, sizeof(st));
      return pend(FIDO_OP_SELECT);
    case CMD_RESET:                                  /* the reset is a vault wipe on the device */
      *rsp_len = status_only(rsp, CTAP2_ERR_NOT_ALLOWED);
      return FIDO_DONE;
    case CMD_CLIENT_PIN:
    default:
      *rsp_len = status_only(rsp, CTAP1_ERR_INVALID_COMMAND);
      return FIDO_DONE;
  }
}

void fido_resume(bool allowed, uint8_t *rsp, uint16_t *rsp_len)
{
  uint8_t op = st.op;
  *rsp_len = 0;
  if (op == FIDO_OP_NONE) {
    *rsp_len = status_only(rsp, CTAP2_ERR_NOT_ALLOWED);
    return;
  }
  /* the application's "allowed" counts only with the hold the kernel saw for this request */
  if (allowed && kernel_serving((const void *)fido_resume) && !kconfirm_take(KC_OP_FIDO, st.seq)) allowed = false;
  if (!allowed) {
    *rsp_len = status_only(rsp, CTAP2_ERR_OPERATION_DENIED);
  } else if (op == FIDO_OP_MAKE) {
    *rsp_len = vault_state() == VAULT_UNLOCKED ? make_finish(rsp) : status_only(rsp, CTAP2_ERR_OPERATION_DENIED);
  } else if (op == FIDO_OP_GET) {
    *rsp_len = vault_state() == VAULT_UNLOCKED ? get_finish(rsp, true) : status_only(rsp, CTAP2_ERR_OPERATION_DENIED);
  } else if (op == FIDO_OP_EXCLUDED) {
    *rsp_len = status_only(rsp, CTAP2_ERR_CREDENTIAL_EXCLUDED);
  } else if (op == FIDO_OP_PROBE) {
    *rsp_len = status_only(rsp, CTAP2_ERR_PIN_NOT_SET);
  } else {
    *rsp_len = status_only(rsp, CTAP2_OK);
  }
  memset(&st, 0, sizeof(st));
}

void fido_cancel(void)
{
  memset(&st, 0, sizeof(st));
  nxt.on = false;
}

bool fido_pending(fido_pending_t *p)
{
  memset(p, 0, sizeof(*p));
  if (st.op == FIDO_OP_NONE) return false;
  p->op = st.op;
  p->count = st.nids;
  p->resident = st.resident;
  p->seq = st.seq;
  copy_text(p->rp, FIDO_SHOW, st.rp, (uint16_t)strlen(st.rp), true);
  copy_text(p->user, FIDO_SHOW, st.user, (uint16_t)strlen(st.user), true);
  return true;
}

void fido_band(uint32_t seq, char *l1, char *l2, uint32_t n)
{
  const char *head = "SECURITY KEY";
  if (st.op != FIDO_OP_NONE && st.seq == seq) {
    head = st.op == FIDO_OP_MAKE ? (st.resident ? "NEW PASSKEY" : "REGISTER KEY") : st.op == FIDO_OP_GET ? "SIGN IN"
                                                                                                         : "SECURITY KEY";
  }
  copy_text(l1, (uint16_t)(n - 1u), head, (uint16_t)strlen(head), true);
  if (st.op != FIDO_OP_NONE && st.seq == seq && st.rp[0]) copy_text(l2, (uint16_t)(n - 1u), st.rp, (uint16_t)strlen(st.rp), true);
  else copy_text(l2, (uint16_t)(n - 1u), "presence only", 13, true);
}
