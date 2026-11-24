/* Diceware wordlist (EFF large list, 7776 words, front-coded in flash).
 * Lookup decodes the whole list every time, so its timing does not depend
 * on the word index (no leak of the generated passphrase). */
#ifndef WORDLIST_H
#define WORDLIST_H

#include <stdbool.h>
#include <stdint.h>

#define WORDLIST_MAXLEN 9u      /* longest word of the EFF large list */
#define WORDLIST_MANY_MAX 10u   /* words per wordlist_get_many() call */

extern const uint16_t wordlist_eff_count;
extern const uint8_t wordlist_eff_maxlen;
extern const uint32_t wordlist_eff_size;
extern const uint8_t wordlist_eff_data[];

/* Word number index (0..count-1) into out (NUL-terminated); returns its
 * length, 0 if index is out of range. */
uint8_t wordlist_get(uint16_t index, char out[WORDLIST_MAXLEN + 1u]);
/* n (<= WORDLIST_MANY_MAX) words in one pass; false if an index is out of
 * range (that word comes back empty). */
bool wordlist_get_many(const uint16_t *index, uint8_t n, char (*out)[WORDLIST_MAXLEN + 1u]);

#endif /* WORDLIST_H */
