/* Password generator (see pwgen.h). */
#include "pwgen.h"

#include <math.h>
#include <stdio.h>
#include <string.h>

#include "wordlist.h"

#define MAX_TRIES 200u     /* redraws until every class is present */

static const char *const class_chars[4] = {
  "abcdefghijklmnopqrstuvwxyz",
  "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
  "0123456789",
  PWGEN_SYMBOL_SET,
};

static void wipe(void *p, size_t n)
{
  volatile uint8_t *v = (volatile uint8_t *)p;
  while (n--) *v++ = 0;
}

void pwgen_defaults(pwgen_opts_t *o)
{
  memset(o, 0, sizeof(*o));
  o->mode = PWGEN_CHARS;
  o->length = 20;
  o->classes = PWGEN_ALL;
  o->no_ambiguous = false;
  o->words = 6;
}

bool pwgen_valid(const pwgen_opts_t *o)
{
  if (o->mode == PWGEN_WORDS) return o->words >= PWGEN_WORDS_MIN && o->words <= PWGEN_WORDS_MAX;
  if (o->mode != PWGEN_CHARS) return false;
  if (o->length < PWGEN_LEN_MIN || o->length > PWGEN_LEN_MAX) return false;
  if ((o->classes & PWGEN_ALL) == 0u || (o->classes & ~PWGEN_ALL) != 0u) return false;
  /* each selected class must fit at least once */
  uint8_t n = 0;
  for (unsigned i = 0; i < 4u; i++) n += (o->classes >> i) & 1u;
  return o->length >= n;
}

uint8_t pwgen_class_of(char c)
{
  for (unsigned i = 0; i < 4u; i++) {
    if (c != '\0' && strchr(class_chars[i], c) != NULL) return (uint8_t)(1u << i);
  }
  return 0;
}

static uint8_t class_alphabet(unsigned cls, bool no_amb, char *out)
{
  uint8_t n = 0;
  for (const char *c = class_chars[cls]; *c; c++) {
    if (no_amb && strchr(PWGEN_AMBIGUOUS, *c) != NULL) continue;
    if (out) out[n] = *c;
    n++;
  }
  return n;
}

uint8_t pwgen_alphabet(const pwgen_opts_t *o, char *out)
{
  uint8_t n = 0;
  for (unsigned i = 0; i < 4u; i++) {
    if (o->classes & (1u << i)) n = (uint8_t)(n + class_alphabet(i, o->no_ambiguous, out + n));
  }
  out[n] = '\0';
  return n;
}

uint16_t pwgen_entropy_bits(const pwgen_opts_t *o)
{
  if (!pwgen_valid(o)) return 0;
  if (o->mode == PWGEN_WORDS) {
    return (uint16_t)floor((double)o->words * log2((double)wordlist_eff_count));
  }
  uint8_t size[4] = { 0 };
  double n = 0;
  for (unsigned i = 0; i < 4u; i++) {
    if (o->classes & (1u << i)) {
      size[i] = class_alphabet(i, o->no_ambiguous, NULL);
      n += size[i];
    }
  }
  /* Fraction of all strings that contain every selected class
   * (inclusion-exclusion over the classes that are missing). */
  double frac = 0;
  for (unsigned s = 0; s < 16u; s++) {
    if ((s & ~o->classes) != 0u) continue;
    double missing = 0;
    int bits = 0;
    for (unsigned i = 0; i < 4u; i++) {
      if (s & (1u << i)) { missing += size[i]; bits++; }
    }
    double term = pow((n - missing) / n, (double)o->length);
    frac += (bits & 1) ? -term : term;
  }
  return (uint16_t)floor((double)o->length * log2(n) + log2(frac));
}

bool pwgen_uniform(pwgen_rng_fn rng, uint32_t n, uint32_t *out)
{
  if (n == 0u || n > 0x80000000u) return false;
  uint32_t limit = (uint32_t)(0x100000000ull - (0x100000000ull % n));   /* multiple of n */
  for (unsigned tries = 0; tries < 64u; tries++) {
    uint32_t r;
    if (!rng(&r, sizeof(r))) return false;
    if (limit == 0u || r < limit) {        /* limit 0: n is a power of two dividing 2^32 */
      *out = r % n;
      return true;
    }
  }
  return false;                            /* p < 2^-64 with a working RNG */
}

static bool gen_chars(const pwgen_opts_t *o, pwgen_rng_fn rng, char *out, size_t *len)
{
  char alpha[80];
  uint8_t n = pwgen_alphabet(o, alpha);
  bool ok = false;
  for (unsigned t = 0; t < MAX_TRIES && !ok; t++) {
    uint8_t seen = 0;
    for (uint8_t i = 0; i < o->length; i++) {
      uint32_t k;
      if (!pwgen_uniform(rng, n, &k)) {
        wipe(alpha, sizeof(alpha));
        return false;
      }
      out[i] = alpha[k];
      seen |= pwgen_class_of(out[i]);
    }
    ok = (seen == o->classes);
  }
  out[o->length] = '\0';
  *len = o->length;
  wipe(alpha, sizeof(alpha));
  return ok;
}

static bool gen_words(const pwgen_opts_t *o, pwgen_rng_fn rng, char *out, size_t *len)
{
  uint16_t idx[WORDLIST_MANY_MAX];
  char w[WORDLIST_MANY_MAX][WORDLIST_MAXLEN + 1u];
  size_t n = 0;
  bool ok = o->words <= WORDLIST_MANY_MAX;
  for (uint8_t i = 0; ok && i < o->words; i++) {
    uint32_t k;
    ok = pwgen_uniform(rng, wordlist_eff_count, &k);
    idx[i] = (uint16_t)k;
  }
  ok = ok && wordlist_get_many(idx, o->words, w);
  for (uint8_t i = 0; ok && i < o->words; i++) {
    size_t l = strlen(w[i]);
    if (l == 0u) ok = false;
    if (i) out[n++] = PWGEN_SEPARATOR;
    memcpy(out + n, w[i], l);
    n += l;
  }
  wipe(idx, sizeof(idx));
  wipe(w, sizeof(w));
  out[n] = '\0';
  *len = n;
  return ok;
}

bool pwgen_generate(const pwgen_opts_t *o, pwgen_rng_fn rng, char *out, size_t max, size_t *len)
{
  size_t l = 0;
  bool ok = false;
  if (max >= PWGEN_OUT_MAX && pwgen_valid(o)) {
    ok = (o->mode == PWGEN_WORDS) ? gen_words(o, rng, out, &l) : gen_chars(o, rng, out, &l);
  }
  if (!ok) {
    if (max) wipe(out, max < PWGEN_OUT_MAX ? max : PWGEN_OUT_MAX);
    l = 0;
  }
  if (len) *len = l;
  return ok;
}

void pwgen_describe(const pwgen_opts_t *o, char *out, size_t max)
{
  if (o->mode == PWGEN_WORDS) {
    snprintf(out, max, "-w %u", o->words);
    return;
  }
  char f[8];
  size_t k = 0;
  if (o->classes & PWGEN_LOWER) f[k++] = 'a';
  if (o->classes & PWGEN_UPPER) f[k++] = 'A';
  if (o->classes & PWGEN_DIGITS) f[k++] = '0';
  if (o->classes & PWGEN_SYMBOLS) f[k++] = '#';
  if (o->no_ambiguous) f[k++] = 's';
  f[k] = '\0';
  snprintf(out, max, "-l %u -%s", o->length, f);
}
