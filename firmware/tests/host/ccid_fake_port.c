/* Fake platform for the smart-card host tests and fuzz targets, see ccid_fake_port.h. */
#include "ccid_fake_port.h"
#include "piv_scan.h"

#include <stdlib.h>
#include <string.h>

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/obj_mac.h>
#include <openssl/sha.h>


bool present = true;
bool stored[PIV_SLOTS];
piv_slot_t store[PIV_SLOTS];
uint8_t store_d[PIV_SLOTS][PIV_KEY_MAX];
bool pins_stored;
piv_pins_t pins;
int saves;
int sign_calls;
int ecdh_calls;
bool fail_saves;

static void default_pins(piv_pins_t *k)
{
  memset(k, 0, sizeof(*k));
  memcpy(k->pin, "123456\xFF\xFF", 8);
  memcpy(k->puk, "12345678", 8);
  k->tries = PIV_PIN_TRIES;
  k->puk_tries = PIV_PUK_TRIES;
}

void fake_store_clear(void)
{
  memset(stored, 0, sizeof(stored));
  memset(store, 0, sizeof(store));
  memset(store_d, 0, sizeof(store_d));
  pins_stored = false;
  default_pins(&pins);
}

bool piv_port_present(void) { return present; }

bool piv_port_load(uint8_t i, piv_slot_t *s)
{
  if (i >= PIV_SLOTS) return false;
  if (stored[i]) *s = store[i];
  else memset(s, 0, sizeof(*s));
  return true;
}

bool piv_port_save(uint8_t i, const piv_slot_t *s, const uint8_t *d)
{
  if (fail_saves || i >= PIV_SLOTS) return false;
  store[i] = *s;
  if (d) {
    memset(store_d[i], 0, PIV_KEY_MAX);
    memcpy(store_d[i], d, piv_alg_len(s->alg));
  }
  stored[i] = true;
  saves++;
  return true;
}

bool piv_port_load_pins(piv_pins_t *k)
{
  if (pins_stored) *k = pins;
  else default_pins(k);
  return true;
}

bool piv_port_save_pins(const piv_pins_t *k)
{
  if (fail_saves) return false;
  pins = *k;
  pins_stored = true;
  saves++;
  return true;
}

bool piv_port_priv(uint8_t i, uint8_t alg, uint8_t d[PIV_KEY_MAX])
{
  if (i >= PIV_SLOTS || !stored[i] || !store[i].has_key || store[i].alg != alg) return false;
  memcpy(d, store_d[i], piv_alg_len(alg));
  return true;
}

static int nid_of(uint8_t alg)
{
  return alg == PIV_ALG_P384 ? NID_secp384r1 : NID_X9_62_prime256v1;
}

static EC_KEY *key_from(uint8_t alg, const uint8_t *d)
{
  EC_KEY *k = EC_KEY_new_by_curve_name(nid_of(alg));
  BIGNUM *bn = BN_bin2bn(d, (int)piv_alg_len(alg), NULL);
  EC_KEY_set_private_key(k, bn);
  BN_free(bn);
  return k;
}

bool piv_port_keygen(uint8_t alg, uint8_t *d, uint8_t *pub)
{
  if (piv_alg_len(alg) == 0u) return false;
  EC_KEY *k = EC_KEY_new_by_curve_name(nid_of(alg));
  if (!EC_KEY_generate_key(k)) return false;
  BN_bn2binpad(EC_KEY_get0_private_key(k), d, (int)piv_alg_len(alg));
  size_t n = EC_POINT_point2oct(EC_KEY_get0_group(k), EC_KEY_get0_public_key(k), POINT_CONVERSION_UNCOMPRESSED,
                                pub, piv_alg_pub(alg), NULL);
  EC_KEY_free(k);
  return n == piv_alg_pub(alg);
}

bool piv_port_sign(uint8_t alg, const uint8_t *d, const uint8_t *pub, const uint8_t *h, uint8_t *r, uint8_t *s)
{
  (void)pub;
  sign_calls++;
  int kl = (int)piv_alg_len(alg);
  if (kl == 0) return false;
  EC_KEY *k = key_from(alg, d);
  ECDSA_SIG *sig = ECDSA_do_sign(h, kl, k);
  EC_KEY_free(k);
  if (!sig) return false;
  BN_bn2binpad(ECDSA_SIG_get0_r(sig), r, kl);
  BN_bn2binpad(ECDSA_SIG_get0_s(sig), s, kl);
  ECDSA_SIG_free(sig);
  return true;
}

bool piv_port_ecdh(uint8_t alg, const uint8_t *d, const uint8_t *peer, uint8_t *secret)
{
  ecdh_calls++;
  int kl = (int)piv_alg_len(alg);
  if (kl == 0) return false;
  EC_KEY *k = key_from(alg, d);
  const EC_GROUP *g = EC_KEY_get0_group(k);
  EC_POINT *q = EC_POINT_new(g), *r = EC_POINT_new(g);
  BIGNUM *x = BN_new();
  bool ok = EC_POINT_oct2point(g, q, peer, piv_alg_pub(alg), NULL) == 1 && EC_POINT_is_on_curve(g, q, NULL) == 1 &&
            EC_POINT_mul(g, r, NULL, q, EC_KEY_get0_private_key(k), NULL) == 1 &&
            EC_POINT_get_affine_coordinates(g, r, x, NULL, NULL) == 1 && BN_bn2binpad(x, secret, kl) == kl;
  BN_free(x);
  EC_POINT_free(q);
  EC_POINT_free(r);
  EC_KEY_free(k);
  return ok;
}

bool piv_port_sha256(const void *data, size_t len, uint8_t out[32])
{
  SHA256(data, len, out);
  return true;
}

bool piv_port_random(void *buf, size_t len)
{
  for (size_t i = 0; i < len; i++) ((uint8_t *)buf)[i] = (uint8_t)rand();
  return true;
}

void piv_port_guid(uint8_t guid[16])
{
  for (int i = 0; i < 16; i++) guid[i] = (uint8_t)(0xA0 + i);
}

void piv_port_wipe(void *p, size_t len) { memset(p, 0, len); }


/* The parsers run directly on the test host (on the device: in the sandbox). */
void *piv_port_scan_area(void)
{
  static piv_scan_t area;
  return &area;
}

uint32_t piv_port_scan(piv_scan_fn fn, void *arg)
{
  return fn(arg);
}
