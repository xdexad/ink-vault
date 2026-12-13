/* Device proof (kernel): see devproof.h. */
#include "devproof.h"

#include <string.h>

#include "crypto.h"
#include "ecc_p256.h"

static uint8_t pub_cache[DEVPROOF_PUB];               /* public: kept after the first answer */
static bool pub_have;

/* d from two DHUK blocks of their own domain, hashed with a counter until it is a valid P-256 scalar. */
static bool derive(uint8_t d[ECC_P256_LEN])
{
  static const char blocks[] = "inkvault-proof-1inkvault-proof-2";
  static const char label[] = "InkVault device proof key v1";
  _Static_assert(sizeof(blocks) - 1u == 32u, "two AES blocks");
  _Alignas(4) uint8_t in[32];
  _Alignas(4) uint8_t buf[32 + sizeof(label) - 1u + 1u];
  bool ok = false;

  memcpy(in, blocks, sizeof(in));
  if (crypto_dhuk_ecb(in, buf, 32)) {
    memcpy(buf + 32, label, sizeof(label) - 1u);
    for (uint8_t ctr = 0; ctr < 16u && !ok; ctr++) {   /* a hash >= n has probability 2^-32 */
      buf[sizeof(buf) - 1u] = ctr;
      ok = crypto_sha256(buf, sizeof(buf), d) && ecc_p256_priv_ok(d);
    }
  }
  crypto_wipe(buf, sizeof(buf));
  if (!ok) crypto_wipe(d, ECC_P256_LEN);
  return ok;
}

bool devproof_answer(const uint8_t challenge[DEVPROOF_CHALLENGE], uint8_t answer[DEVPROOF_ANSWER])
{
  static const char domain[] = "InkVault device proof v1";
  uint8_t d[ECC_P256_LEN], h[CRYPTO_SHA256_LEN];
  uint8_t msg[sizeof(domain) - 1u + DEVPROOF_CHALLENGE];
  bool ok = derive(d);
  if (ok && !pub_have) {
    ok = ecc_p256_pub_from(d, pub_cache);
    pub_have = ok;
  }
  memcpy(msg, domain, sizeof(domain) - 1u);
  memcpy(msg + sizeof(domain) - 1u, challenge, DEVPROOF_CHALLENGE);
  ok = ok && crypto_sha256(msg, sizeof(msg), h) &&
       ecc_p256_sign(d, pub_cache, h, answer + DEVPROOF_PUB, answer + DEVPROOF_PUB + 32u);
  crypto_wipe(d, sizeof(d));
  if (ok) memcpy(answer, pub_cache, DEVPROOF_PUB);
  else memset(answer, 0, DEVPROOF_ANSWER);
  return ok;
}
