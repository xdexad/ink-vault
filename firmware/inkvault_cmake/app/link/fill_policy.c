/* FILL policy helpers, see fill_policy.h. */
#include "fill_policy.h"

#include <string.h>

static const char *const suffixes[] = {
  "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.nz", "co.jp",
  "com.br", "gov.sk", "gov.cz", "co.at", "or.at",
};

static char lower(char c) { return (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c; }

static bool starts_ci(const char *s, size_t len, const char *prefix)
{
  size_t n = strlen(prefix);
  if (len < n) return false;
  for (size_t i = 0; i < n; i++) {
    if (lower(s[i]) != prefix[i]) return false;
  }
  return true;
}

size_t fill_host_of_url(const char *url, size_t len, char *out, size_t max)
{
  size_t b = 0, e;
  if (max == 0u) return 0;
  out[0] = '\0';
  while (b < len && (url[b] == ' ' || url[b] == '\t')) b++;
  while (len > b && (url[len - 1u] == ' ' || url[len - 1u] == '\t')) len--;
  if (starts_ci(url + b, len - b, "app:")) {
    size_t n = 0;
    for (size_t i = b; i < len && n + 1u < max; i++) out[n++] = lower(url[i]);
    out[n] = '\0';
    return n;
  }
  for (size_t i = b; i + 2u < len; i++) {              /* skip "scheme://" */
    if (url[i] == ':' && url[i + 1u] == '/' && url[i + 2u] == '/') {
      b = i + 3u;
      break;
    }
    if (url[i] == '/' || url[i] == '?' || url[i] == '#') break;
  }
  e = b;
  while (e < len && url[e] != '/' && url[e] != '?' && url[e] != '#') e++;
  for (size_t i = e; i > b; i--) {                     /* user info */
    if (url[i - 1u] == '@') {
      b = i;
      break;
    }
  }
  if (b < e && url[b] == '[') {                        /* [IPv6]:port */
    b++;
    size_t c = b;
    while (c < e && url[c] != ']') c++;
    e = c;
  } else {
    for (size_t i = b; i < e; i++) {
      if (url[i] == ':') {
        e = i;
        break;
      }
    }
  }
  while (e > b && url[e - 1u] == '.') e--;
  size_t n = 0;
  for (size_t i = b; i < e && n + 1u < max; i++) out[n++] = lower(url[i]);
  out[n] = '\0';
  return n;
}

const char *fill_registrable(const char *host, size_t len, size_t *rlen)
{
  size_t dots = 0, last = len, prev = len, prev2 = len;
  bool numeric = true;
  *rlen = len;
  if (len >= 4u && memcmp(host, "app:", 4) == 0) return host;
  for (size_t i = len; i > 0u; i--) {
    char c = host[i - 1u];
    if (c == '.') {
      dots++;
      if (dots == 1u) last = i - 1u;
      else if (dots == 2u) prev = i - 1u;
      else if (dots == 3u) prev2 = i - 1u;
    } else if (c < '0' || c > '9') {
      numeric = false;
    }
  }
  (void)last;
  if (dots < 2u || numeric) return host;
  /* host = ... prev2 . a . b . c with b.c the last two labels */
  const char *two = host + prev + 1u;
  size_t tl = len - prev - 1u;
  for (size_t i = 0; i < sizeof(suffixes) / sizeof(suffixes[0]); i++) {
    if (strlen(suffixes[i]) == tl && memcmp(two, suffixes[i], tl) == 0) {
      size_t start = (dots >= 3u) ? prev2 + 1u : 0u;
      *rlen = len - start;
      return host + start;
    }
  }
  *rlen = tl;
  return two;
}

bool fill_same_site(const char *a, size_t al, const char *b, size_t bl)
{
  size_t ra, rb;
  const char *pa = fill_registrable(a, al, &ra);
  const char *pb = fill_registrable(b, bl, &rb);
  return ra > 0u && ra == rb && memcmp(pa, pb, ra) == 0;
}

bool fill_host_match(const char *eh, size_t el, const char *d, size_t dl)
{
  if (el == 0u || dl == 0u) return false;
  if (el > 2u && eh[0] == '*' && eh[1] == '.') {
    const char *base = eh + 2;
    size_t bl = el - 2u;
    if (dl == bl) return memcmp(d, base, bl) == 0;
    return dl > bl + 1u && d[dl - bl - 1u] == '.' && memcmp(d + dl - bl, base, bl) == 0;
  }
  return el == dl && memcmp(eh, d, el) == 0;
}

static bool contains_ci(const char *hay, size_t hl, const char *needle, size_t nl)
{
  if (nl == 0u || nl > hl) return false;
  for (size_t i = 0; i + nl <= hl; i++) {
    size_t k = 0;
    while (k < nl && lower(hay[i + k]) == lower(needle[k])) k++;
    if (k == nl) return true;
  }
  return false;
}

static void trim(const char **s, size_t *len)
{
  while (*len && (**s == ' ')) { (*s)++; (*len)--; }
  while (*len && (*s)[*len - 1u] == ' ') (*len)--;
}

bool fill_lookalike(const char *looks, size_t ll, const char *title, size_t tl)
{
  trim(&looks, &ll);
  trim(&title, &tl);
  if (ll < 3u || tl < 3u) return false;
  return contains_ci(title, tl, looks, ll) || contains_ci(looks, ll, title, tl);
}

bool fill_type_allowed(uint8_t kind, uint8_t type)
{
  if (type == FILL_T_OTHER) return true;
  switch (kind) {
    case FILL_KIND_LOGIN:
      return type == FILL_T_USERNAME || type == FILL_T_EMAIL || type == FILL_T_PASSWORD ||
             type == FILL_T_CURRENT_PW || type == FILL_T_TOTP;
    case FILL_KIND_TOTP:
      return type == FILL_T_TOTP;
    case FILL_KIND_CHANGE:
      return type == FILL_T_USERNAME || type == FILL_T_EMAIL || type == FILL_T_CURRENT_PW ||
             type == FILL_T_NEW_PW;
    case FILL_KIND_IDENTITY:
      return type == FILL_T_EMAIL || (type >= FILL_T_ID_FIRST && type <= FILL_T_ID_LAST);
    case FILL_KIND_CARD:
      return type >= FILL_T_CC_NAME && type <= FILL_T_CC_EXP_YEAR4;
    default:
      return false;
  }
}

bool fill_type_secret(uint8_t type)
{
  return type == FILL_T_PASSWORD || type == FILL_T_CURRENT_PW || type == FILL_T_NEW_PW || type == FILL_T_TOTP ||
         type == FILL_T_ID_FIRST + 8u || type == FILL_T_ID_LAST || type == FILL_T_CC_NUMBER;
}

bool fill_card_number_ok(const char *d, size_t n)
{
  if (n < 12u || n > 19u) return false;
  unsigned sum = 0;
  for (size_t i = 0; i < n; i++) {
    char c = d[n - 1u - i];
    if (c < '0' || c > '9') return false;
    unsigned v = (unsigned)(c - '0');
    if (i & 1u) {
      v *= 2u;
      if (v > 9u) v -= 9u;
    }
    sum += v;
  }
  return sum % 10u == 0u;
}

int fill_wrap_domain(const char *d, size_t n, size_t width, char out[][FILL_WRAP_MAX], int max_lines)
{
  if (width == 0u || width >= FILL_WRAP_MAX || max_lines <= 0) return 0;
  int lines = 0;
  size_t cur = 0;                                  /* characters on the current line */
  size_t i = 0;
  while (i < n) {
    size_t e = i;                                  /* the label with its trailing dot: d[i..e) */
    while (e < n && d[e] != '.') e++;
    if (e < n) e++;
    while (i < e) {
      size_t len = e - i;
      if (cur > 0u && cur + len <= width) {         /* fits after what is on the line */
        memcpy(&out[lines - 1][cur], &d[i], len);
        cur += len;
        out[lines - 1][cur] = '\0';
        i = e;
        break;
      }
      if (lines >= max_lines) return 0;
      lines++;
      cur = 0;
      size_t take = len;
      if (take > width) {                          /* long label: cut after its last '-' within width */
        take = width;
        for (size_t k = width; k > 0u; k--) {
          if (d[i + k - 1u] == '-') { take = k; break; }
        }
      }
      memcpy(out[lines - 1], &d[i], take);
      cur = take;
      out[lines - 1][cur] = '\0';
      i += take;
      if (take < len) cur = width;                 /* the rest of the label starts a new line */
    }
  }
  return lines;
}

bool fill_card_expiry_ok(const char *d, size_t n)
{
  if (n != 5u || d[2] != '/') return false;
  for (size_t i = 0; i < 5u; i++) if (i != 2u && (d[i] < '0' || d[i] > '9')) return false;
  int m = (d[0] - '0') * 10 + (d[1] - '0');
  return m >= 1 && m <= 12;
}

const char *fill_type_word(uint8_t type)
{
  static const char *const login[] = { "other", "user", "e-mail", "password", "current pw", "new pw", "2FA code" };
  static const char *const id[] = { "first name", "last name", "full name", "street", "city", "postal code",
                                    "country", "phone", "birth date", "ID number" };
  if (type <= FILL_T_TOTP) return login[type];
  if (type >= FILL_T_ID_FIRST && type <= FILL_T_ID_LAST) return id[type - FILL_T_ID_FIRST];
  static const char *const cc[] = { "card holder", "card number", "card expiry", "exp. month", "exp. year",
                                    "exp. year" };
  if (type >= FILL_T_CC_NAME && type <= FILL_T_CC_EXP_YEAR4) return cc[type - FILL_T_CC_NAME];
  return NULL;
}

bool fill_domain_ok(const char *d, size_t len)
{
  if (len == 0u || len > FILL_DOMAIN_MAX) return false;
  bool app = len > 4u && memcmp(d, "app:", 4) == 0;
  for (size_t i = 0; i < len; i++) {
    char c = d[i];
    if (c >= 'A' && c <= 'Z') return false;
    if (app) {
      if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == ':' || c == '.' || c == '_' || c == '-')) {
        return false;
      }
    } else if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.')) {
      return false;
    }
  }
  return true;
}
