/* Device fingerprint (kernel): see devfp.h. */
#include "devfp.h"

#include <string.h>

#include "crypto.h"

static uint8_t fp_cache[DEVFP_LEN];
static bool fp_have;

static bool compute(uint8_t out[DEVFP_LEN])
{
  static const char block[] = "inkvault-devfp-1";        /* one AES block, its own domain */
  static const char label[] = "InkVault device fingerprint v1";
  _Static_assert(sizeof(block) - 1u == 16u, "the DHUK input is one AES block");
  _Alignas(4) uint8_t in[16];
  _Alignas(4) uint8_t buf[16 + sizeof(label) - 1u];
  uint8_t h[CRYPTO_SHA256_LEN];

  memcpy(in, block, sizeof(in));
  bool ok = crypto_dhuk_ecb(in, buf, 16);
  memcpy(buf + 16, label, sizeof(label) - 1u);
  ok = ok && crypto_sha256(buf, sizeof(buf), h);
  if (ok) memcpy(out, h, DEVFP_LEN);
  crypto_wipe(buf, sizeof(buf));
  crypto_wipe(h, sizeof(h));
  return ok;
}

bool devfp_get(uint8_t out[DEVFP_LEN])
{
  if (!fp_have) {
    if (!compute(fp_cache)) return false;
    fp_have = true;
  }
  memcpy(out, fp_cache, DEVFP_LEN);
  return true;
}
