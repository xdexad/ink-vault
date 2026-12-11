/* Password check, kernel side (pwcheck.h). The passwords are read into SRAM2
 * buffers and wiped before every return; only flags and keyed tags leave. */
#include "pwcheck.h"

#include <string.h>

#include "crypto.h"
#include "entries.h"
#include "rtc_clock.h"
#include "secret_ram.h"
#include "vlog.h"

#define PW_MAX 255u

static uint8_t pw_a[PW_MAX] SECRET_RAM;
static uint8_t pw_b[PW_MAX] SECRET_RAM;
static uint8_t user[64] SECRET_RAM;
static uint8_t tag_key[32] SECRET_RAM;
static bool keyed;

/* Well-known passwords (compared in lower case, also with up to 4 digits after them). */
static const char *const common[] = {
  "password", "passwort", "qwerty", "qwertz", "azerty", "letmein", "welcome", "admin", "administrator",
  "iloveyou", "monkey", "dragon", "football", "baseball", "sunshine", "princess", "master", "shadow",
  "superman", "trustno1", "abc", "abcd", "abcdef", "test", "guest", "login", "secret", "changeme",
  "passw0rd", "p@ssw0rd", "p@ssword", "qwe", "asdf", "asdfgh", "zxcvbn", "hello", "freedom", "whatever",
  "starwars", "pokemon", "computer", "internet", "summer", "winter", "spring", "autumn", "default",
};

static uint8_t lower(uint8_t c)
{
  return (c >= 'A' && c <= 'Z') ? (uint8_t)(c + 32u) : c;
}

static bool is_digit(uint8_t c)
{
  return c >= '0' && c <= '9';
}

static bool is_common(const uint8_t *pw, uint16_t len)
{
  bool digits = true;
  for (uint16_t i = 0; i < len; i++) digits = digits && is_digit(pw[i]);
  if (digits) {                                             /* 1234, 123456789, 987654, 000000 */
    bool up = true, down = true;
    for (uint16_t i = 1; i < len; i++) {
      if (pw[i] != (uint8_t)(pw[i - 1u] + 1u) && !(pw[i - 1u] == '9' && pw[i] == '0')) up = false;
      if (pw[i] != (uint8_t)(pw[i - 1u] - 1u)) down = false;
    }
    return len <= 6u || up || down;
  }
  uint16_t core = len;
  while (core > 0u && (uint16_t)(len - core) < 4u && is_digit(pw[core - 1u])) core--;   /* "password123" */
  for (size_t k = 0; k < sizeof(common) / sizeof(common[0]); k++) {
    size_t n = strlen(common[k]);
    if (n != core) continue;
    uint16_t i = 0;
    while (i < core && lower(pw[i]) == (uint8_t)common[k][i]) i++;
    if (i == core) return true;
  }
  return false;
}

static bool alnum(uint8_t c)
{
  c = lower(c);
  return is_digit(c) || (c >= 'a' && c <= 'z') || c >= 0x80u;
}

static bool contains(const uint8_t *pw, uint16_t len, const uint8_t *u, uint16_t ulen)
{
  for (uint16_t s = 0; ulen != 0u && s + ulen <= len; s++) {
    uint16_t i = 0;
    while (i < ulen && lower(pw[s + i]) == lower(u[i])) i++;
    if (i == ulen) return true;
  }
  return false;
}

/* The user name (its local part for an e-mail address) of 3 or more characters, or one of its
 * parts of 5 or more ("kim.sommer": "sommer"; not "demo" of "demo.user"). */
static bool contains_user(const uint8_t *pw, uint16_t len, const uint8_t *u, uint16_t ulen)
{
  for (uint16_t i = 0; i < ulen; i++) {
    if (u[i] == '@') { ulen = i; break; }
  }
  while (ulen > 0u && u[ulen - 1u] == ' ') ulen--;
  if (ulen >= 3u && contains(pw, len, u, ulen)) return true;
  for (uint16_t a = 0; a < ulen;) {
    uint16_t b = a;
    while (b < ulen && alnum(u[b])) b++;
    uint16_t n = (uint16_t)(b - a);
    if (n >= 5u && n < ulen && contains(pw, len, u + a, n)) return true;
    a = (uint16_t)(b + 1u);
  }
  return false;
}

uint8_t pwcheck_rules(const uint8_t *pw, uint16_t len, const uint8_t *u, uint16_t ulen)
{
  if (len == 0u) return 0;
  uint8_t f = PWCHECK_HAS;
  bool lo = false, up = false, dig = false, other = false, same = true;
  for (uint16_t i = 0; i < len; i++) {
    uint8_t c = pw[i];
    if (c >= 'a' && c <= 'z') lo = true;
    else if (c >= 'A' && c <= 'Z') up = true;
    else if (is_digit(c)) dig = true;
    else other = true;
    if (c != pw[0]) same = false;
  }
  unsigned kinds = (unsigned)lo + (unsigned)up + (unsigned)dig + (unsigned)other;
  if (len < 8u) f |= PWCHECK_SHORT;
  if (same || (kinds == 1u && len < 16u)) f |= PWCHECK_SIMPLE;
  if (is_common(pw, len)) f |= PWCHECK_COMMON;
  if (contains_user(pw, len, u, ulen)) f |= PWCHECK_USER;
  return f;
}

/* The password (and, if wanted, the user name) of an entry; false for key records and errors. */
static bool read_pw(uint16_t id, uint8_t *pw, uint16_t *len, uint16_t *ulen)
{
  uint8_t type = 0;
  *len = 0;
  if (ulen) *ulen = 0;
  if (!vlog_exists(id, &type, NULL) || type == ENTRY_KEY) return false;
  entry_want_t w[2] = { { FIELD_PASSWORD, pw, PW_MAX, 0, false }, { FIELD_USER, user, sizeof(user), 0, true } };
  if (entry_fields(id, w, ulen ? 2u : 1u) != VLOG_OK) {
    crypto_wipe(pw, PW_MAX);
    crypto_wipe(user, sizeof(user));
    return false;
  }
  *len = w[0].len;
  if (ulen) *ulen = w[1].len;
  return true;
}

bool pwcheck_entry(uint16_t id, pwcheck_info_t *out)
{
  uint16_t len = 0, ulen = 0;
  out->tag = 0;
  out->flags = 0;
  if (!read_pw(id, pw_a, &len, &ulen)) return false;
  if (len != 0u) {
    if (!keyed) {
      if (!crypto_random(tag_key, sizeof(tag_key))) {
        crypto_wipe(pw_a, sizeof(pw_a));
        crypto_wipe(user, sizeof(user));
        return false;
      }
      keyed = true;
    }
    uint8_t mac[CRYPTO_SHA256_LEN];
    bool ok = crypto_hmac_sha256(tag_key, sizeof(tag_key), pw_a, len, mac);
    if (ok) {
      out->tag = (uint32_t)mac[0] | (uint32_t)mac[1] << 8 | (uint32_t)mac[2] << 16 | (uint32_t)mac[3] << 24;
      out->flags = pwcheck_rules(pw_a, len, user, ulen);
      uint32_t set = 0, now = 0;
      if (entry_changed(id, &set) && rtc_clock_is_set() && rtc_clock_get_unix(&now, NULL) && now > set &&
          (now - set) / 86400u > ENTRY_PW_OLD_DAYS)
        out->flags |= PWCHECK_OLD;
    }
    crypto_wipe(mac, sizeof(mac));
  }
  crypto_wipe(pw_a, sizeof(pw_a));
  crypto_wipe(user, sizeof(user));
  return true;
}

bool pwcheck_same(uint16_t a, uint16_t b)
{
  uint16_t la = 0, lb = 0;
  bool same = a != b && read_pw(a, pw_a, &la, NULL) && read_pw(b, pw_b, &lb, NULL) &&
              la != 0u && la == lb && crypto_equal(pw_a, pw_b, la);
  crypto_wipe(pw_a, sizeof(pw_a));
  crypto_wipe(pw_b, sizeof(pw_b));
  return same;
}
