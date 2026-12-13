/* Minimal CBOR, see cbor.h. */
#include "cbor.h"

#include <string.h>

void cbw_init(cbw_t *w, uint8_t *buf, uint16_t max)
{
  w->p = buf;
  w->n = 0;
  w->max = max;
  w->err = false;
}

static void put(cbw_t *w, const void *d, uint16_t len)
{
  if (w->err || len > (uint16_t)(w->max - w->n)) {
    w->err = true;
    return;
  }
  memcpy(w->p + w->n, d, len);
  w->n = (uint16_t)(w->n + len);
}

void cbw_head(cbw_t *w, uint8_t major, uint32_t val)
{
  uint8_t b[5];
  uint16_t k;
  major = (uint8_t)(major << 5);
  if (val < 24u) { b[0] = (uint8_t)(major | val); k = 1; }
  else if (val <= 0xFFu) { b[0] = (uint8_t)(major | 24u); b[1] = (uint8_t)val; k = 2; }
  else if (val <= 0xFFFFu) { b[0] = (uint8_t)(major | 25u); b[1] = (uint8_t)(val >> 8); b[2] = (uint8_t)val; k = 3; }
  else {
    b[0] = (uint8_t)(major | 26u);
    b[1] = (uint8_t)(val >> 24); b[2] = (uint8_t)(val >> 16); b[3] = (uint8_t)(val >> 8); b[4] = (uint8_t)val;
    k = 5;
  }
  put(w, b, k);
}

void cbw_int(cbw_t *w, int32_t v)
{
  if (v >= 0) cbw_head(w, CBOR_UINT, (uint32_t)v);
  else cbw_head(w, CBOR_NEG, (uint32_t)(-(v + 1)));
}

void cbw_bytes(cbw_t *w, const void *data, uint16_t len)
{
  cbw_head(w, CBOR_BYTES, len);
  put(w, data, len);
}

void cbw_text(cbw_t *w, const char *s, uint16_t len)
{
  cbw_head(w, CBOR_TEXT, len);
  put(w, s, len);
}

void cbw_str(cbw_t *w, const char *s)
{
  cbw_text(w, s, (uint16_t)strlen(s));
}

void cbw_bool(cbw_t *w, bool v)
{
  uint8_t b = v ? 0xF5u : 0xF4u;
  put(w, &b, 1);
}

void cbr_init(cbr_t *r, const uint8_t *buf, uint16_t len)
{
  r->p = buf;
  r->n = len;
  r->pos = 0;
  r->err = false;
}

uint8_t cbr_peek(const cbr_t *r)
{
  if (r->err || r->pos >= r->n) return 0xFFu;
  return (uint8_t)(r->p[r->pos] >> 5);
}

bool cbr_head(cbr_t *r, uint8_t *major, uint32_t *val)
{
  if (r->err || r->pos >= r->n) goto bad;
  uint8_t b = r->p[r->pos++];
  uint8_t ai = b & 0x1Fu;
  uint32_t v;
  *major = (uint8_t)(b >> 5);
  if (ai < 24u) {
    v = ai;
  } else if (ai <= 26u) {
    uint16_t k = ai == 24u ? 1u : ai == 25u ? 2u : 4u;
    if (k > (uint16_t)(r->n - r->pos)) goto bad;
    v = 0;
    for (uint16_t i = 0; i < k; i++) v = (v << 8) | r->p[r->pos++];
  } else {
    goto bad;                                   /* 64-bit arguments, indefinite lengths, reserved */
  }
  if (*major == CBOR_SIMPLE && ai >= 24u) goto bad;   /* floats and extended simple values */
  *val = v;
  return true;
bad:
  r->err = true;
  return false;
}

bool cbr_skip(cbr_t *r)
{
  uint32_t left[8];                             /* items still to skip on each level */
  int depth = 0;
  uint32_t total = 0;
  left[0] = 1;
  while (!r->err) {
    while (depth >= 0 && left[depth] == 0u) depth--;
    if (depth < 0) return true;
    left[depth]--;
    uint8_t major;
    uint32_t v;
    if (!cbr_head(r, &major, &v) || ++total > 256u) break;
    if (major == CBOR_BYTES || major == CBOR_TEXT) {
      if (v > (uint32_t)(r->n - r->pos)) break;
      r->pos = (uint16_t)(r->pos + v);
    } else if (major == CBOR_ARRAY || major == CBOR_MAP) {
      if (v > 256u || depth + 1 >= 8) break;
      left[++depth] = major == CBOR_MAP ? 2u * v : v;
    } else if (major == 6u) {
      break;                                    /* tags are not used by CTAP2 */
    }
  }
  r->err = true;
  return false;
}

bool cbr_int(cbr_t *r, int32_t *v)
{
  uint8_t major;
  uint32_t a;
  if (!cbr_head(r, &major, &a)) return false;
  if ((major != CBOR_UINT && major != CBOR_NEG) || a > 0x7FFFFFFFu) {
    r->err = true;
    return false;
  }
  *v = major == CBOR_UINT ? (int32_t)a : -1 - (int32_t)a;
  return true;
}

static bool string(cbr_t *r, uint8_t want, const uint8_t **d, uint16_t *len)
{
  uint8_t major;
  uint32_t a;
  if (!cbr_head(r, &major, &a)) return false;
  if (major != want || a > (uint32_t)(r->n - r->pos)) {
    r->err = true;
    return false;
  }
  *d = r->p + r->pos;
  *len = (uint16_t)a;
  r->pos = (uint16_t)(r->pos + a);
  return true;
}

bool cbr_bytes(cbr_t *r, const uint8_t **data, uint16_t *len)
{
  return string(r, CBOR_BYTES, data, len);
}

bool cbr_text(cbr_t *r, const char **s, uint16_t *len)
{
  return string(r, CBOR_TEXT, (const uint8_t **)s, len);
}

bool cbr_bool(cbr_t *r, bool *v)
{
  uint8_t major;
  uint32_t a;
  if (!cbr_head(r, &major, &a)) return false;
  if (major != CBOR_SIMPLE || (a != 20u && a != 21u)) {
    r->err = true;
    return false;
  }
  *v = a == 21u;
  return true;
}

static bool count(cbr_t *r, uint8_t want, uint32_t *n)
{
  uint8_t major;
  if (!cbr_head(r, &major, n)) return false;
  if (major != want || *n > 256u) {
    r->err = true;
    return false;
  }
  return true;
}

bool cbr_map(cbr_t *r, uint32_t *n) { return count(r, CBOR_MAP, n); }
bool cbr_array(cbr_t *r, uint32_t *n) { return count(r, CBOR_ARRAY, n); }

bool cbr_text_is(const char *s, uint16_t len, const char *want)
{
  size_t k = strlen(want);
  return len == k && memcmp(s, want, k) == 0;
}
