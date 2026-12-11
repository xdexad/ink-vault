/* Password check, kernel side: weak and reused passwords without handing a
 * password to the application. For each entry the kernel reports flags and a
 * keyed 32-bit tag of the password (HMAC-SHA256 under a random key made at the
 * first check after each start, never stored), so the application can find
 * candidate groups of equal passwords; pwcheck_same() confirms a pair exactly.
 * The application side (pwscan.c) builds the result for the menu screen and
 * the console. */
#ifndef PWCHECK_H
#define PWCHECK_H

#include <stdbool.h>
#include <stdint.h>

#define PWCHECK_HAS      0x01u   /* the entry has a password (the other bits only then) */
#define PWCHECK_SHORT    0x02u   /* fewer than 8 characters */
#define PWCHECK_SIMPLE   0x04u   /* one kind of character (only digits, only lower case, ...), under 16 */
#define PWCHECK_COMMON   0x08u   /* a well-known password, possibly with a few digits after it */
#define PWCHECK_USER     0x10u   /* contains the entry's user name */
#define PWCHECK_OLD      0x20u   /* set more than ENTRY_PW_OLD_DAYS ago (date known, clock set); not "weak" */
#define PWCHECK_WEAK     (PWCHECK_SHORT | PWCHECK_SIMPLE | PWCHECK_COMMON | PWCHECK_USER)

typedef struct {
  uint32_t tag;      /* keyed tag of the password (0 without one) */
  uint8_t flags;     /* PWCHECK_* */
} pwcheck_info_t;

/* Flags and tag of one entry. false: no such entry or not readable (key records
 * of the smart card are never checked). */
bool pwcheck_entry(uint16_t id, pwcheck_info_t *out);
/* true when both entries have a password and the passwords are equal. */
bool pwcheck_same(uint16_t a, uint16_t b);

/* The rules on a plain value (also used by the host tests). */
uint8_t pwcheck_rules(const uint8_t *pw, uint16_t len, const uint8_t *user, uint16_t ulen);

#endif /* PWCHECK_H */
