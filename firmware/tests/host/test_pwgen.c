/* Host tests for the password generator and the diceware wordlist.
 * Usage: test_pwgen <path to eff_large_wordlist.txt> */
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pwgen.h"
#include "wordlist.h"

static int failures;
#define CHECK(c)                                                         \
  do {                                                                   \
    if (!(c)) {                                                          \
      printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c);                \
      failures++;                                                        \
    }                                                                    \
  } while (0)

/* xorshift64* test generator */
static uint64_t st = 0x9E3779B97F4A7C15ull;
static bool test_rng(void *buf, size_t len)
{
  uint8_t *p = buf;
  while (len--) {
    st ^= st >> 12; st ^= st << 25; st ^= st >> 27;
    *p++ = (uint8_t)((st * 2685821657736338717ull) >> 56);
  }
  return true;
}
static bool fail_rng(void *buf, size_t len) { (void)buf; (void)len; return false; }

/* Feeds a fixed sequence of 32-bit values. */
static const uint32_t *seq;
static size_t seq_n, seq_i;
static bool seq_rng(void *buf, size_t len)
{
  if (len != 4 || seq_i >= seq_n) return false;
  memcpy(buf, &seq[seq_i++], 4);
  return true;
}

static void test_wordlist(const char *path)
{
  FILE *f = fopen(path, "r");
  CHECK(f != NULL);
  if (!f) return;
  CHECK(wordlist_eff_count == 7776);
  CHECK(wordlist_eff_maxlen == WORDLIST_MAXLEN);
  char line[64], w[WORDLIST_MAXLEN + 1];
  int i = 0;
  while (fgets(line, sizeof(line), f)) {
    char *t = strchr(line, '\t');
    if (!t) continue;
    t++;
    t[strcspn(t, "\r\n")] = '\0';
    uint8_t l = wordlist_get((uint16_t)i, w);
    if (l != strlen(t) || strcmp(w, t) != 0) {
      printf("word %d: got '%s' want '%s'\n", i, w, t);
      failures++;
    }
    i++;
  }
  fclose(f);
  CHECK(i == 7776);
  CHECK(wordlist_get(7776, w) == 0 && w[0] == '\0');

  /* several words in one pass == single lookups; out of range rejected */
  uint16_t idx[WORDLIST_MANY_MAX] = { 7775, 0, 3887, 0, 1, 7774, 42, 999, 5000, 6000 };
  char many[WORDLIST_MANY_MAX][WORDLIST_MAXLEN + 1];
  CHECK(wordlist_get_many(idx, WORDLIST_MANY_MAX, many));
  for (unsigned j = 0; j < WORDLIST_MANY_MAX; j++) {
    wordlist_get(idx[j], w);
    CHECK(strcmp(w, many[j]) == 0);
  }
  CHECK(!wordlist_get_many(idx, WORDLIST_MANY_MAX + 1, many));
  idx[2] = 7776;
  CHECK(!wordlist_get_many(idx, 3, many) && many[2][0] == '\0' && strcmp(many[1], "abacus") == 0);
}

static void test_uniform(void)
{
  uint32_t r;
  /* n = 3: limit = 2^32 - (2^32 % 3) = 4294967295; values >= limit rejected */
  static const uint32_t s1[] = { 0xFFFFFFFFu, 7u };
  seq = s1; seq_n = 2; seq_i = 0;
  CHECK(pwgen_uniform(seq_rng, 3, &r) && r == 1 && seq_i == 2);
  /* power of two: nothing rejected */
  static const uint32_t s2[] = { 0xFFFFFFFFu };
  seq = s2; seq_n = 1; seq_i = 0;
  CHECK(pwgen_uniform(seq_rng, 16, &r) && r == 15);
  CHECK(!pwgen_uniform(fail_rng, 10, &r));
  CHECK(!pwgen_uniform(test_rng, 0, &r));
}

static void test_entropy(void)
{
  pwgen_opts_t o;
  pwgen_defaults(&o);
  /* 20 of 74 symbols = 124.2 bit, minus the "every class" constraint */
  uint16_t b = pwgen_entropy_bits(&o);
  printf("entropy default %u bit\n", b);
  CHECK(b >= 122 && b <= 124);
  o.classes = PWGEN_LOWER;
  o.length = 10;                         /* 10 * log2(26) = 47.0 */
  CHECK(pwgen_entropy_bits(&o) == 47);
  o.classes = PWGEN_DIGITS;
  o.length = 8;                          /* 8 * log2(10) = 26.6 */
  CHECK(pwgen_entropy_bits(&o) == 26);
  o.mode = PWGEN_WORDS;
  o.words = 6;                           /* 6 * 12.925 = 77.5 */
  CHECK(pwgen_entropy_bits(&o) == 77);
  o.words = 3;
  CHECK(pwgen_entropy_bits(&o) == 0);    /* invalid */
  /* exact check of the constraint on a tiny case: 8 chars, digits+symbols */
  o.mode = PWGEN_CHARS;
  o.classes = PWGEN_DIGITS | PWGEN_SYMBOLS;
  o.length = 8;
  double all = pow(22, 8), valid = all - pow(10, 8) - pow(12, 8);
  CHECK(pwgen_entropy_bits(&o) == (uint16_t)floor(log2(valid)));
}

static void test_chars(void)
{
  pwgen_opts_t o;
  char out[PWGEN_OUT_MAX], alpha[80];
  size_t len;
  pwgen_defaults(&o);
  CHECK(pwgen_alphabet(&o, alpha) == 74);
  o.no_ambiguous = true;
  CHECK(pwgen_alphabet(&o, alpha) == 69);
  CHECK(strpbrk(alpha, PWGEN_AMBIGUOUS) == NULL);

  /* membership, classes always present, short lengths too */
  for (unsigned cls = 1; cls <= PWGEN_ALL; cls++) {
    for (unsigned l = PWGEN_LEN_MIN; l <= PWGEN_LEN_MAX; l += 7) {
      o.classes = (uint8_t)cls;
      o.length = (uint8_t)l;
      o.no_ambiguous = (l & 1) != 0;
      pwgen_alphabet(&o, alpha);
      for (int k = 0; k < 50; k++) {
        CHECK(pwgen_generate(&o, test_rng, out, sizeof(out), &len));
        CHECK(len == l && strlen(out) == l);
        uint8_t seen = 0;
        for (size_t i = 0; i < len; i++) {
          if (!strchr(alpha, out[i])) { printf("char %c not in alphabet\n", out[i]); failures++; }
          seen |= pwgen_class_of(out[i]);
        }
        CHECK(seen == cls);
      }
    }
  }

  /* distribution: chi-square over the 74 symbols, 64-char passwords */
  pwgen_defaults(&o);
  o.length = 64;
  uint8_t n = pwgen_alphabet(&o, alpha);
  long cnt[128] = { 0 }, total = 0;
  for (int k = 0; k < 20000; k++) {
    CHECK(pwgen_generate(&o, test_rng, out, sizeof(out), &len));
    for (size_t i = 0; i < len; i++) cnt[(unsigned char)out[i]]++;
    total += (long)len;
  }
  double e = (double)total / n, chi = 0;
  for (uint8_t i = 0; i < n; i++) {
    double d = cnt[(unsigned char)alpha[i]] - e;
    chi += d * d / e;
  }
  printf("chi2 %.1f (df %u)\n", chi, n - 1);
  CHECK(chi < 130.0);                    /* p ~ 1e-4 for df 73 */

  /* invalid options and RNG failure wipe the output */
  memset(out, 'x', sizeof(out));
  o.length = 3;
  CHECK(!pwgen_generate(&o, test_rng, out, sizeof(out), &len) && len == 0 && out[0] == 0);
  pwgen_defaults(&o);
  memset(out, 'x', sizeof(out));
  CHECK(!pwgen_generate(&o, fail_rng, out, sizeof(out), &len) && len == 0 && out[5] == 0);
  CHECK(!pwgen_generate(&o, test_rng, out, PWGEN_OUT_MAX - 1, &len));
}

static void test_words(void)
{
  pwgen_opts_t o;
  char out[PWGEN_OUT_MAX], w[WORDLIST_MAXLEN + 1];
  size_t len;
  pwgen_defaults(&o);
  o.mode = PWGEN_WORDS;
  for (unsigned n = PWGEN_WORDS_MIN; n <= PWGEN_WORDS_MAX; n++) {
    o.words = (uint8_t)n;
    CHECK(pwgen_generate(&o, test_rng, out, sizeof(out), &len));
    CHECK(len == strlen(out) && len < PWGEN_OUT_MAX);
    /* EFF words contain '-' themselves ("drop-down"), so count >= n */
    unsigned seps = 0;
    for (size_t i = 0; i < len; i++) seps += out[i] == PWGEN_SEPARATOR;
    CHECK(seps >= n - 1);
  }
  /* fixed indices -> known words */
  static const uint32_t s[] = { 0, 7775, 1000 };
  seq = s; seq_n = 3; seq_i = 0;
  o.words = 4;
  CHECK(!pwgen_generate(&o, seq_rng, out, sizeof(out), &len));   /* 4th value missing */
  o.words = PWGEN_WORDS_MIN;
  static const uint32_t s4[] = { 0, 7775, 1000, 1 };
  seq = s4; seq_n = 4; seq_i = 0;
  CHECK(pwgen_generate(&o, seq_rng, out, sizeof(out), &len));
  char want[64];
  wordlist_get(1000, w);
  snprintf(want, sizeof(want), "abacus-zoom-%s-abdomen", w);
  CHECK(strcmp(out, want) == 0);
}

static void test_describe(void)
{
  pwgen_opts_t o;
  char s[24];
  pwgen_defaults(&o);
  pwgen_describe(&o, s, sizeof(s));
  CHECK(strcmp(s, "-l 20 -aA0#") == 0);
  o.no_ambiguous = true;
  o.classes = PWGEN_LOWER | PWGEN_DIGITS;
  pwgen_describe(&o, s, sizeof(s));
  CHECK(strcmp(s, "-l 20 -a0s") == 0);
  o.mode = PWGEN_WORDS;
  pwgen_describe(&o, s, sizeof(s));
  CHECK(strcmp(s, "-w 6") == 0);
}

int main(int argc, char **argv)
{
  if (argc < 2) {
    printf("usage: %s eff_large_wordlist.txt\n", argv[0]);
    return 2;
  }
  test_wordlist(argv[1]);
  test_uniform();
  test_entropy();
  test_chars();
  test_words();
  test_describe();
  printf(failures ? "FAILED (%d failures)\n" : "OK (%d failures)\n", failures);
  return failures ? 1 : 0;
}
