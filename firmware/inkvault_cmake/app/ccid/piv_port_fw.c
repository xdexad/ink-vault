/* Firmware platform of the PIV applet (piv_port.h): each slot (9A, 9C, 9D) lives in one vault entry of type
 * ENTRY_KEY (encrypted at rest like every record), crypto on the PKA / HASH / RNG, the card is present while
 * the vault is unlocked.
 *
 * Record fields (tags 64..71 are outside every link whitelist; link PUT refuses ENTRY_KEY records): title
 * "PIV 9x key", slot, private scalar (secret, 32 or 48 bytes), public key (65 bytes: P-256, 97: P-384),
 * certificate DER. The 9A record also holds the PIV
 * PIN and PUK (secret) and their tries counters (devices before the PUK stored only that record). */
#include "piv_port.h"

#include <string.h>

#include "console.h"
#include "crypto.h"
#include "ecc_p256.h"
#include "ecc_p384.h"
#include "entries.h"
#include "main.h"
#include "piv_scan.h"
#include "sandbox.h"
#include "vault.h"
#include "vlog.h"

#define TAG_SLOT       64u
#define TAG_PRIV       65u
#define TAG_PUB        66u
#define TAG_CERT       67u
#define TAG_PIN        68u
#define TAG_TRIES      69u
#define TAG_PUK        70u
#define TAG_PUK_TRIES  71u

static const uint8_t SLOT_ID[PIV_SLOTS] = { 0x9A, 0x9C, 0x9D };
static const char *const TITLE[PIV_SLOTS] = { "PIV 9A key", "PIV 9C key", "PIV 9D key" };
static const uint8_t DEFAULT_PIN[PIV_PIN_LEN] = { '1', '2', '3', '4', '5', '6', 0xFF, 0xFF };
static const uint8_t DEFAULT_PUK[PIV_PIN_LEN] = { '1', '2', '3', '4', '5', '6', '7', '8' };

bool piv_port_present(void)
{
  return vault_state() == VAULT_UNLOCKED;
}

/* id of the record of slot i, 0 if none */
static uint16_t find(uint8_t i)
{
  for (uint16_t id = vlog_next(0); id != 0u && id < VLOG_ID_ENTRY_END; id = vlog_next(id)) {
    uint8_t type = 0;
    if (!vlog_exists(id, &type, NULL) || type != ENTRY_KEY) continue;
    uint8_t slot = 0;
    uint16_t l = 0;
    if (entry_field(id, (entry_field_t)TAG_SLOT, &slot, 1, &l) == VLOG_OK && l == 1u && slot == SLOT_ID[i]) return id;
  }
  return 0;
}

bool piv_port_load(uint8_t i, piv_slot_t *s)
{
  memset(s, 0, sizeof(*s));
  if (i >= PIV_SLOTS || !piv_port_present()) return false;
  uint16_t id = find(i);
  if (id == 0u) return true;
  uint16_t l = 0;
  if (entry_field(id, (entry_field_t)TAG_PUB, s->pub, sizeof(s->pub), &l) != VLOG_OK) return false;
  s->has_key = (l == PIV_P256_PUB || l == PIV_P384_PUB);
  s->alg = l == PIV_P384_PUB ? PIV_ALG_P384 : PIV_ALG_P256;
  if (entry_field(id, (entry_field_t)TAG_CERT, s->cert, sizeof(s->cert), &l) != VLOG_OK) return false;
  s->cert_len = l;
  return true;
}

bool piv_port_save(uint8_t i, const piv_slot_t *s, const uint8_t *d)
{
  if (i >= PIV_SLOTS || !piv_port_present()) return false;
  uint16_t id = find(i);
  uint8_t slot = SLOT_ID[i];
  entry_field_desc_t f[5];
  uint32_t n = 0;
  f[n++] = (entry_field_desc_t){ FIELD_TITLE, (uint16_t)strlen(TITLE[i]), TITLE[i] };
  f[n++] = (entry_field_desc_t){ TAG_SLOT, 1, &slot };
  uint16_t pl = s->has_key ? piv_alg_pub(s->alg) : 0u, kl = piv_alg_len(s->alg);
  if (s->has_key && pl == 0u) return false;
  if (s->has_key) f[n++] = (entry_field_desc_t){ TAG_PUB, pl, s->pub };
  f[n++] = (entry_field_desc_t){ TAG_CERT, s->cert_len, s->cert };      /* len 0 removes it */
  if (d) {
    if (kl == 0u) return false;
    f[n++] = (entry_field_desc_t){ TAG_PRIV, kl, d };
  }
  return entry_update(&id, ENTRY_KEY, f, n) == VLOG_OK;
}

/* one PIN / PUK field of the 9A record, the default when it is missing */
static void load_ref(uint16_t id, uint8_t tag, uint8_t ttag, uint8_t max, const uint8_t *def, uint8_t *v,
                     uint8_t *tries)
{
  uint16_t l = 0;
  memcpy(v, def, PIV_PIN_LEN);
  *tries = max;
  if (id == 0u) return;
  uint8_t buf[PIV_PIN_LEN];
  if (entry_field(id, (entry_field_t)tag, buf, sizeof(buf), &l) == VLOG_OK && l == PIV_PIN_LEN) {
    memcpy(v, buf, sizeof(buf));
  }
  crypto_wipe(buf, sizeof(buf));
  uint8_t t = 0;
  if (entry_field(id, (entry_field_t)ttag, &t, 1, &l) == VLOG_OK && l == 1u && t <= max) *tries = t;
}

bool piv_port_load_pins(piv_pins_t *k)
{
  memset(k, 0, sizeof(*k));
  if (!piv_port_present()) return false;
  uint16_t id = find(0);
  load_ref(id, TAG_PIN, TAG_TRIES, PIV_PIN_TRIES, DEFAULT_PIN, k->pin, &k->tries);
  load_ref(id, TAG_PUK, TAG_PUK_TRIES, PIV_PUK_TRIES, DEFAULT_PUK, k->puk, &k->puk_tries);
  return true;
}

bool piv_port_save_pins(const piv_pins_t *k)
{
  if (!piv_port_present()) return false;
  uint16_t id = find(0);
  uint8_t slot = SLOT_ID[0];
  entry_field_desc_t f[6];
  uint32_t n = 0;
  if (id == 0u) {                       /* no 9A record yet: create one without a key */
    f[n++] = (entry_field_desc_t){ FIELD_TITLE, (uint16_t)strlen(TITLE[0]), TITLE[0] };
    f[n++] = (entry_field_desc_t){ TAG_SLOT, 1, &slot };
  }
  f[n++] = (entry_field_desc_t){ TAG_PIN, PIV_PIN_LEN, k->pin };
  f[n++] = (entry_field_desc_t){ TAG_TRIES, 1, &k->tries };
  f[n++] = (entry_field_desc_t){ TAG_PUK, PIV_PIN_LEN, k->puk };
  f[n++] = (entry_field_desc_t){ TAG_PUK_TRIES, 1, &k->puk_tries };
  return entry_update(&id, id == 0u ? ENTRY_KEY : 0u, f, n) == VLOG_OK;
}

bool piv_port_priv(uint8_t i, uint8_t alg, uint8_t d[PIV_KEY_MAX])
{
  uint16_t id = (i < PIV_SLOTS && piv_port_present()) ? find(i) : 0u;
  uint16_t l = 0, kl = piv_alg_len(alg);
  if (id == 0u || kl == 0u || entry_field(id, (entry_field_t)TAG_PRIV, d, PIV_KEY_MAX, &l) != VLOG_OK || l != kl) {
    crypto_wipe(d, PIV_KEY_MAX);
    return false;
  }
  return true;
}

bool piv_port_ecdh(uint8_t alg, const uint8_t *d, const uint8_t *peer, uint8_t *secret)
{
  if (alg == PIV_ALG_P384) return ecc_p384_ecdh(d, peer, secret);      /* checks the point first */
  return alg == PIV_ALG_P256 && ecc_p256_pub_ok(peer) && ecc_p256_ecdh(d, peer, secret);
}

bool piv_port_keygen(uint8_t alg, uint8_t *d, uint8_t *pub)
{
  if (alg == PIV_ALG_P384) return ecc_p384_keygen(d, pub);
  return alg == PIV_ALG_P256 && ecc_p256_keygen(d, pub);
}

/* ------------------------------------------------------------------ */
/* ECDSA on the PKA (protected mode): crypto/ecc_p256.c, crypto/ecc_p384.c */

bool piv_port_sign(uint8_t alg, const uint8_t *d, const uint8_t *pub, const uint8_t *h, uint8_t *r, uint8_t *s)
{
  if (alg == PIV_ALG_P384) return ecc_p384_sign(d, pub, h, r, s);
  return alg == PIV_ALG_P256 && ecc_p256_sign(d, pub, h, r, s);
}

/* ------------------------------------------------------------------ */

bool piv_port_sha256(const void *data, size_t len, uint8_t out[32])
{
  return crypto_sha256(data, len, out);
}

bool piv_port_random(void *buf, size_t len)
{
  return crypto_random(buf, len);
}

void piv_port_guid(uint8_t guid[16])
{
  static const char tag[] = "InkVault PIV";
  uint8_t in[12 + sizeof(tag) - 1u], h[32];
  /* the UID registers allow 32-bit reads only: a byte-wise memcpy is a bus fault (st-errata.md) */
  const volatile uint32_t *uid = (const volatile uint32_t *)UID_BASE;
  for (int i = 0; i < 3; i++) {
    uint32_t w = uid[i];
    memcpy(&in[4 * i], &w, 4);
  }
  memcpy(in + 12, tag, sizeof(tag) - 1u);
  if (!crypto_sha256(in, sizeof(in), h)) memset(h, 0, sizeof(h));
  memcpy(guid, h, 16);
}

void piv_port_wipe(void *p, size_t len)
{
  crypto_wipe(p, len);
}

/* The command data parsers run unprivileged in the sandbox (piv_scan.h, sandbox.h). */
_Static_assert(sizeof(piv_scan_t) <= SANDBOX_DATA_SIZE, "PIV parser data fits the sandbox");

void *piv_port_scan_area(void)
{
  return sandbox_data();
}

uint32_t piv_port_scan(piv_scan_fn fn, void *arg)
{
  return sandbox_call(fn, arg);
}

/* Console self-test (kernel call), per curve: sign with a fresh key, verify, verify a tampered hash; P-384 also
 * runs its curve checks (1 * G, point check, ECDH of two keys). */
static bool selftest_alg(uint8_t alg, const char *name)
{
  uint8_t d[PIV_KEY_MAX], pub[PIV_PUB_MAX], h[PIV_KEY_MAX] = { 0 }, r[PIV_KEY_MAX], sg[PIV_KEY_MAX];
  uint16_t kl = piv_alg_len(alg);
  bool ok = piv_port_keygen(alg, d, pub) &&
            crypto_sha256("InkVault PIV selftest", sizeof("InkVault PIV selftest") - 1u, h + (kl - 32u)) &&
            piv_port_sign(alg, d, NULL, h, r, sg);
  bool p384 = alg == PIV_ALG_P384;
  bool good = ok && (p384 ? ecc_p384_verify(pub, h, r, sg) : ecc_p256_verify(pub, h, r, sg));
  h[kl - 1u] ^= 1u;
  bool bad = ok && (p384 ? ecc_p384_verify(pub, h, r, sg) : ecc_p256_verify(pub, h, r, sg));
  bool curve = !p384 || ecc_p384_selftest();
  crypto_wipe(d, sizeof(d));
  bool pass = ok && good && !bad && curve;
  console_printf("ccid selftest: ECDSA %s sign %s, verify %s, tampered hash %s%s -> %s\n", name, ok ? "ok" : "FAILED",
                 good ? "ok" : "FAILED", bad ? "ACCEPTED" : "rejected",
                 p384 ? (curve ? ", curve and ECDH ok" : ", curve or ECDH FAILED") : "", pass ? "PASS" : "FAIL");
  return pass;
}

void piv_port_selftest(void)
{
  bool a = selftest_alg(PIV_ALG_P256, "P-256");
  bool b = selftest_alg(PIV_ALG_P384, "P-384");
  console_printf("ccid selftest: %s\n", a && b ? "PASS" : "FAIL");
}
