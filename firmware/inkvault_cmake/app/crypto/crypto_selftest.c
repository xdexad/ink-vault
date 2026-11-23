/* Known-answer tests for the crypto wrappers (crypto_selftest()). */
#include <string.h>

#include "console.h"
#include "crypto.h"

static int hexval(char c)
{
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  return -1;
}

static size_t unhex(const char *s, uint8_t *out)
{
  size_t n = 0;
  while (s[0] && s[1]) {
    out[n++] = (uint8_t)((hexval(s[0]) << 4) | hexval(s[1]));
    s += 2;
  }
  return n;
}

static bool report(bool verbose, const char *name, bool ok)
{
  if (verbose) console_printf("  %-28s %s\n", name, ok ? "ok" : "FAIL");
  return ok;
}

static bool check_hex(const uint8_t *got, const char *want_hex)
{
  uint8_t want[64];
  size_t n = unhex(want_hex, want);
  return memcmp(got, want, n) == 0;
}

/* GCM spec (McGrew & Viega) test cases 14 and 16, AES-256. */
static bool gcm_case(const char *k, const char *iv, const char *a, const char *p, const char *c, const char *t)
{
  uint8_t key[32], nonce[12], aad[32], pt[64], ct[64], exp_ct[64], tag[16], exp_tag[16], back[64];
  unhex(k, key);
  unhex(iv, nonce);
  size_t al = unhex(a, aad), pl = unhex(p, pt);
  unhex(c, exp_ct);
  unhex(t, exp_tag);
  bool ok = crypto_gcm_encrypt(key, nonce, aad, al, pt, ct, pl, tag) &&
            memcmp(ct, exp_ct, pl) == 0 && memcmp(tag, exp_tag, 16) == 0 &&
            crypto_gcm_decrypt(key, nonce, aad, al, ct, back, pl, tag) && memcmp(back, pt, pl) == 0;
  tag[0] ^= 1u;                                           /* tampered tag must fail */
  return ok && !crypto_gcm_decrypt(key, nonce, aad, al, ct, back, pl, tag);
}

bool crypto_selftest(bool verbose)
{
  bool all = true;
  uint8_t out[32];

  all &= report(verbose, "SHA-256 \"abc\"",
                crypto_sha256("abc", 3, out) &&
                check_hex(out, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));

  uint8_t k0b[20];
  memset(k0b, 0x0b, sizeof(k0b));
  all &= report(verbose, "HMAC-SHA1 RFC 2202 #1",
                crypto_hmac_sha1(k0b, 20, "Hi There", 8, out) &&
                check_hex(out, "b617318655057264e28bc0b6fb378c8ef146be00"));
  all &= report(verbose, "HMAC-SHA256 RFC 4231 #1",
                crypto_hmac_sha256(k0b, 20, "Hi There", 8, out) &&
                check_hex(out, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"));

  all &= report(verbose, "AES-256-GCM case 14",
                gcm_case("0000000000000000000000000000000000000000000000000000000000000000",
                         "000000000000000000000000", "", "00000000000000000000000000000000",
                         "cea7403d4d606b6e074ec5d3baf39d18", "d0d1c8a799996bf0265b98b5d48ab919"));
  all &= report(verbose, "AES-256-GCM case 16",
                gcm_case("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
                         "cafebabefacedbaddecaf888", "feedfacedeadbeeffeedfacedeadbeefabaddad2",
                         "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
                         "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
                         "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
                         "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
                         "76fc6ece0f4e1768cddf8853bb2d551b"));

  /* Odd lengths (not a multiple of 4) with dirty bytes after the buffers:
   * a 22-byte prefix of case 16 must give the prefix of its ciphertext (CTR)
   * and decrypt back. Catches HAL partial-word over-reads (IV-ERR-010). */
  {
    uint8_t key[32], nonce[12], aad[20], pt[64], ct[64], back[64], tag[16], exp[64];
    unhex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308", key);
    unhex("cafebabefacedbaddecaf888", nonce);
    unhex("feedfacedeadbeeffeedfacedeadbeefabaddad2", aad);
    unhex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72", pt);
    unhex("522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa", exp);
    bool ok = true;
    for (size_t n = 1; n <= 23u && ok; n++) {
      memset(pt + n, 0xA5, 8);                        /* dirt after the plaintext */
      memset(ct, 0x5A, sizeof(ct));
      ok = crypto_gcm_encrypt(key, nonce, aad, 20, pt, ct, n, tag) && memcmp(ct, exp, n) == 0;
      memset(ct + n, 0xC3, 8);                        /* dirt after the ciphertext */
      ok = ok && crypto_gcm_decrypt(key, nonce, aad, 20, ct, back, n, tag) && memcmp(back, pt, n) == 0;
      unhex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72", pt);
    }
    /* Empty data (GMAC over the AAD only), as used by tombstones. */
    ok = ok && crypto_gcm_encrypt(key, nonce, aad, 20, NULL, ct, 0, tag) &&
         crypto_gcm_decrypt(key, nonce, aad, 20, ct, back, 0, tag);
    all &= report(verbose, "AES-256-GCM odd lengths 0..23", ok);
  }

  /* SAES + DHUK: no reference values exist (device-unique); check that it
   * works, is deterministic and is not the identity. */
  uint8_t in[32], d1[32], d2[32];
  for (int i = 0; i < 32; i++) in[i] = (uint8_t)i;
  bool dh = crypto_dhuk_ecb(in, d1, 32) && crypto_dhuk_ecb(in, d2, 32) &&
            memcmp(d1, d2, 32) == 0 && memcmp(d1, in, 32) != 0 && memcmp(d1, d1 + 16, 16) != 0;
  crypto_wipe(d1, sizeof(d1));
  crypto_wipe(d2, sizeof(d2));
  all &= report(verbose, "SAES DHUK (deterministic)", dh);

  /* RNG: works, output differs between calls and is not constant. */
  uint8_t r1[32], r2[32];
  bool rng = crypto_random(r1, 32) && crypto_random(r2, 32) && memcmp(r1, r2, 32) != 0;
  int same = 0;
  for (int i = 1; i < 32; i++) same += (r1[i] == r1[0]);
  rng = rng && same < 8;
  all &= report(verbose, "RNG health (basic)", rng);

  if (verbose) console_printf("selftest %s\n", all ? "PASSED" : "FAILED");
  return all;
}
