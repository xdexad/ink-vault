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
bool stored;
piv_slot_t store;
uint8_t store_d[32];
int saves;
int sign_calls;
bool fail_saves;

bool piv_port_present(void) { return present; }

bool piv_port_load(piv_slot_t *s)
{
  if (stored) {
    *s = store;
  } else {
    memset(s, 0, sizeof(*s));
    static const uint8_t def[8] = { '1', '2', '3', '4', '5', '6', 0xFF, 0xFF };
    memcpy(s->pin, def, 8);
    s->tries = PIV_PIN_TRIES;
  }
  return true;
}

bool piv_port_save(const piv_slot_t *s, const uint8_t *d)
{
  if (fail_saves) return false;
  store = *s;
  if (d) memcpy(store_d, d, 32);
  stored = true;
  saves++;
  return true;
}

bool piv_port_save_tries(uint8_t tries)
{
  if (fail_saves) return false;
  if (!stored) piv_port_load(&store);
  store.tries = tries;
  stored = true;
  saves++;
  return true;
}

bool piv_port_priv(uint8_t d[32])
{
  if (!stored || !store.has_key) return false;
  memcpy(d, store_d, 32);
  return true;
}

static EC_KEY *key_from(const uint8_t d[32])
{
  EC_KEY *k = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
  BIGNUM *bn = BN_bin2bn(d, 32, NULL);
  EC_KEY_set_private_key(k, bn);
  BN_free(bn);
  return k;
}

bool piv_port_keygen(uint8_t d[32], uint8_t pub[65])
{
  EC_KEY *k = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
  if (!EC_KEY_generate_key(k)) return false;
  BN_bn2binpad(EC_KEY_get0_private_key(k), d, 32);
  size_t n = EC_POINT_point2oct(EC_KEY_get0_group(k), EC_KEY_get0_public_key(k), POINT_CONVERSION_UNCOMPRESSED,
                                pub, 65, NULL);
  EC_KEY_free(k);
  return n == 65;
}

bool piv_port_sign(const uint8_t d[32], const uint8_t pub[65], const uint8_t h[32], uint8_t r[32], uint8_t s[32])
{
  (void)pub;
  sign_calls++;
  EC_KEY *k = key_from(d);
  ECDSA_SIG *sig = ECDSA_do_sign(h, 32, k);
  EC_KEY_free(k);
  if (!sig) return false;
  BN_bn2binpad(ECDSA_SIG_get0_r(sig), r, 32);
  BN_bn2binpad(ECDSA_SIG_get0_s(sig), s, 32);
  ECDSA_SIG_free(sig);
  return true;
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
