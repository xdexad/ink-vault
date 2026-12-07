/* FILL policy helpers: host of a
 * URL, registrable domain, look-alike test, field type table. Pure functions
 * without hardware access, unit-tested on the host (tests/host/test_fill_policy.c).
 * The host library mirrors them in host/inkvault_agent/link/policy.py. */
#ifndef FILL_POLICY_H
#define FILL_POLICY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Plan kinds and wire field types (FILL_BEGIN). */
#define FILL_KIND_LOGIN     1u
#define FILL_KIND_TOTP      2u
#define FILL_KIND_CHANGE    3u
#define FILL_KIND_IDENTITY  4u
#define FILL_KIND_CARD      5u    /* payment card form (any site, confirmed every time, never a flow grant) */

#define FILL_T_OTHER        0u
#define FILL_T_USERNAME     1u
#define FILL_T_EMAIL        2u
#define FILL_T_PASSWORD     3u
#define FILL_T_CURRENT_PW   4u
#define FILL_T_NEW_PW       5u
#define FILL_T_TOTP         6u
#define FILL_T_ID_FIRST     16u   /* given_name */
#define FILL_T_ID_LAST      25u   /* id_number */
#define FILL_T_CC_NAME      26u   /* card holder */
#define FILL_T_CC_NUMBER    27u   /* card number (secret: guarded chunks) */
#define FILL_T_CC_EXP       28u   /* "MM/YY" */
#define FILL_T_CC_EXP_MONTH 29u   /* "MM" */
#define FILL_T_CC_EXP_YEAR  30u   /* "YY" */
#define FILL_T_CC_EXP_YEAR4 31u   /* "YYYY" */

#define FILL_DOMAIN_MAX     100u
#define FILL_HOST_MAX       100u

/* Host of a URL, lower case: scheme, user info, port, path, query, fragment
 * removed. "app:<id>" is returned lower case as is. Returns the length (0 if
 * none); out gets a NUL-terminated string of at most max-1 characters. */
size_t fill_host_of_url(const char *url, size_t len, char *out, size_t max);

/* Registrable part of a lower-case host: last two labels, three under a known
 * two-label public suffix (co.uk, gov.sk, ...); app:<id>, IP addresses and
 * one- or two-label hosts as they are. Returns a pointer into host. */
const char *fill_registrable(const char *host, size_t len, size_t *rlen);

/* Same registrable domain (both lower case). Used only for the look-alike
 * warning, never to allow a fill (e.g. a.github.io and b.github.io). */
bool fill_same_site(const char *a, size_t al, const char *b, size_t bl);

/* An entry bound to entry_host may fill on domain: exact match; an entry
 * host "*.base" matches base and any subdomain of it (explicit wildcard). */
bool fill_host_match(const char *entry_host, size_t el, const char *domain, size_t dl);

/* Look-alike: looks (the page claims to be) and title (an entry bound
 * elsewhere) both have at least 3 characters and one contains the other,
 * ASCII case-insensitive. */
bool fill_lookalike(const char *looks, size_t ll, const char *title, size_t tl);

/* Field type allowed in a plan of this kind (FILL_T_OTHER always). */
bool fill_type_allowed(uint8_t kind, uint8_t type);
/* Secret field types are typed in guarded chunks (password, current/new password,
 * TOTP code, birth date, ID number); the device decides, never the host. */
bool fill_type_secret(uint8_t type);
/* Short word for the screens ("user", "password", "2FA code", ...); NULL if unknown. */
const char *fill_type_word(uint8_t type);

/* Card number = 12..19 ASCII digits with a valid Luhn check digit. */
bool fill_card_number_ok(const char *d, size_t n);
/* Card expiry "MM/YY", month 01..12. */
bool fill_card_expiry_ok(const char *d, size_t n);

/* The shop host in full on the card screen. Splits d into labels (each keeps
 * its trailing dot) packed into lines of <= width characters; a label longer than width is cut after
 * its last '-' within width, else hard at width. Lines go to out[i] (width + 1 bytes each, NUL-ended).
 * Returns the number of lines, or 0 when more than max_lines would be needed. */
#define FILL_WRAP_MAX 21u
int fill_wrap_domain(const char *d, size_t n, size_t width, char out[][FILL_WRAP_MAX], int max_lines);

/* Domain from FILL_BEGIN, 1..100 characters: a host name [a-z0-9.-] or
 * app:<id> with [a-z0-9:._-] (IDN stays as xn-- labels). */
bool fill_domain_ok(const char *d, size_t len);

#endif /* FILL_POLICY_H */
