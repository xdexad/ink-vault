/* Password generator: random characters from selected classes or diceware
 * passphrases (EFF large list), drawn from a caller-supplied random source
 * (the TRNG on the device, a test generator on the host). Indices are
 * unbiased (rejection sampling); with several classes every class appears
 * at least once (whole password redrawn otherwise), and the entropy shown
 * accounts for that. Hardware-independent: tested on the host. */
#ifndef PWGEN_H
#define PWGEN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define PWGEN_LOWER   0x01u
#define PWGEN_UPPER   0x02u
#define PWGEN_DIGITS  0x04u
#define PWGEN_SYMBOLS 0x08u
#define PWGEN_ALL     0x0Fu

/* Symbols: typeable on the en-US layout, no quotes, backslash, space or
 * dead keys of common layouts, accepted by most sites. */
#define PWGEN_SYMBOL_SET "!#$%&*+-=?@_"
/* Removed by no_ambiguous: 0/O, 1/l/I. */
#define PWGEN_AMBIGUOUS  "0O1lI"

#define PWGEN_LEN_MIN   8u
#define PWGEN_LEN_MAX   64u
#define PWGEN_WORDS_MIN 4u
#define PWGEN_WORDS_MAX 10u
#define PWGEN_SEPARATOR '-'
#define PWGEN_OUT_MAX   112u   /* buffer size for any result incl. NUL */

typedef enum { PWGEN_CHARS = 0, PWGEN_WORDS = 1 } pwgen_mode_t;

typedef struct {
  uint8_t mode;          /* pwgen_mode_t */
  uint8_t length;        /* characters (CHARS) */
  uint8_t classes;       /* PWGEN_LOWER | ... (CHARS) */
  bool no_ambiguous;     /* CHARS */
  uint8_t words;         /* WORDS */
} pwgen_opts_t;

/* Fill buf with len random bytes; false on failure. */
typedef bool (*pwgen_rng_fn)(void *buf, size_t len);

void pwgen_defaults(pwgen_opts_t *o);
bool pwgen_valid(const pwgen_opts_t *o);

/* The characters of the selected classes (CHARS mode), NUL-terminated;
 * returns the count. out must hold 80 bytes. */
uint8_t pwgen_alphabet(const pwgen_opts_t *o, char *out);
/* Class bit of one character (0 if none). */
uint8_t pwgen_class_of(char c);

/* Entropy of one result in bits (rounded down). */
uint16_t pwgen_entropy_bits(const pwgen_opts_t *o);

/* Uniform random number below n (1..2^31) by rejection. */
bool pwgen_uniform(pwgen_rng_fn rng, uint32_t n, uint32_t *out);

/* Generate into out (max >= PWGEN_OUT_MAX), NUL-terminated; *len = length.
 * False on invalid options or RNG failure (out wiped). */
bool pwgen_generate(const pwgen_opts_t *o, pwgen_rng_fn rng, char *out, size_t max, size_t *len);

/* Short command-line form of the options, e.g. "-l 20 -aA0#" or "-w 6". */
void pwgen_describe(const pwgen_opts_t *o, char *out, size_t max);

#endif /* PWGEN_H */
