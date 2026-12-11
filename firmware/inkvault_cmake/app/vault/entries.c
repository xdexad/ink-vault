/* Vault entries (TLV), see entries.h.
 * Record plaintext: repeated [tag u8][len u16 LE][value]. */
#include "entries.h"
#include "kernel.h"

#include <string.h>

#include "crypto.h"
#include "secret_ram.h"

static uint8_t plain[VLOG_MAX_DATA] SECRET_RAM;
static uint8_t merged[VLOG_MAX_DATA] SECRET_RAM;

vlog_result_t entry_write(uint16_t *id, entry_type_t type, const entry_field_desc_t *fields, uint32_t count)
{
  uint32_t n = 0;
  for (uint32_t i = 0; i < count; i++) {
    if (n + 3u + fields[i].len > sizeof(plain)) {
      crypto_wipe(plain, n);
      return VLOG_ERR_TOO_BIG;
    }
    plain[n++] = fields[i].tag;
    plain[n++] = (uint8_t)fields[i].len;
    plain[n++] = (uint8_t)(fields[i].len >> 8);
    memcpy(&plain[n], fields[i].data, fields[i].len);
    n += fields[i].len;
  }
  uint16_t use = *id;
  if (use == 0u) {
    use = vlog_new_id();
    if (use == 0u) {
      crypto_wipe(plain, n);
      return VLOG_ERR_IDS;
    }
  }
  vlog_result_t r = vlog_put(use, (uint8_t)type, plain, (uint16_t)n);
  crypto_wipe(plain, n);
  if (r == VLOG_OK) *id = use;
  return r;
}

static bool put_field(uint32_t *n, uint8_t tag, const void *data, uint16_t len)
{
  if (*n + 3u + len > sizeof(merged)) return false;
  merged[(*n)++] = tag;
  merged[(*n)++] = (uint8_t)len;
  merged[(*n)++] = (uint8_t)(len >> 8);
  memcpy(&merged[*n], data, len);
  *n += len;
  return true;
}

vlog_result_t entry_update(uint16_t *id, uint8_t type, const entry_field_desc_t *fields, uint32_t count)
{
  uint16_t old = 0;
  uint8_t old_type = 0;
  uint32_t n = 0;
  vlog_result_t r = VLOG_OK;

  if (*id != 0u) {
    r = vlog_get(*id, &old_type, plain, sizeof(plain), &old);
    if (r != VLOG_OK) {
      crypto_wipe(plain, sizeof(plain));                     /* nothing left behind */
      return r;
    }
    /* keep the stored fields that are not given */
    for (uint32_t i = 0; i + 3u <= old;) {
      uint8_t t = plain[i];
      uint16_t l = (uint16_t)(plain[i + 1] | (plain[i + 2] << 8));
      if (i + 3u + l > old) break;
      bool given = false;
      for (uint32_t k = 0; k < count; k++) given = given || fields[k].tag == t;
      if (!given && !put_field(&n, t, &plain[i + 3], l)) r = VLOG_ERR_TOO_BIG;
      i += 3u + l;
    }
  }
  for (uint32_t k = 0; k < count && r == VLOG_OK; k++) {
    if (fields[k].len != 0u && !put_field(&n, fields[k].tag, fields[k].data, fields[k].len)) r = VLOG_ERR_TOO_BIG;
  }
  if (type == 0u) type = old_type;
  if (r == VLOG_OK && type == 0u) r = VLOG_ERR_NOT_FOUND;
  uint16_t use = *id;
  if (r == VLOG_OK && use == 0u) {
    use = vlog_new_id();
    if (use == 0u) r = VLOG_ERR_IDS;
  }
  if (r == VLOG_OK) r = vlog_put(use, type, merged, (uint16_t)n);
  if (r == VLOG_OK) *id = use;
  crypto_wipe(plain, old);
  crypto_wipe(merged, n);
  return r;
}

vlog_result_t entry_summary(uint16_t id, uint32_t *tags, char *title, uint16_t max, uint16_t *tlen)
{
  uint16_t n = 0;
  *tags = 0;
  if (tlen) *tlen = 0;
  vlog_result_t r = vlog_get(id, NULL, plain, sizeof(plain), &n);
  if (r != VLOG_OK) return r;
  for (uint32_t i = 0; i + 3u <= n;) {
    uint8_t t = plain[i];
    uint16_t l = (uint16_t)(plain[i + 1] | (plain[i + 2] << 8));
    if (i + 3u + l > n) break;
    if (t < 32u) *tags |= 1uL << t;
    if (t == FIELD_TITLE && title && tlen) {
      *tlen = l > max ? max : l;
      memcpy(title, &plain[i + 3], *tlen);
    }
    i += 3u + l;
  }
  crypto_wipe(plain, n);
  return VLOG_OK;
}

/* A smart-card key record (private key, PIN) gives the application its title only;
 * the kernel's own PIV code reads it directly. */
static bool hidden(uint8_t type, uint8_t tag, const void *fn)
{
  return type == ENTRY_KEY && tag != FIELD_TITLE && kernel_serving(fn);
}

vlog_result_t entry_field(uint16_t id, entry_field_t tag, void *out, uint16_t max, uint16_t *len)
{
  uint16_t n = 0;
  uint8_t type = 0;
  *len = 0;
  vlog_result_t r = vlog_get(id, &type, plain, sizeof(plain), &n);
  if (r != VLOG_OK) return r;
  if (hidden(type, (uint8_t)tag, (const void *)entry_field)) {
    crypto_wipe(plain, n);
    return VLOG_OK;                                     /* absent */
  }
  for (uint32_t i = 0; i + 3u <= n;) {
    uint8_t t = plain[i];
    uint16_t l = (uint16_t)(plain[i + 1] | (plain[i + 2] << 8));
    if (i + 3u + l > n) break;
    if (t == tag) {
      if (l > max) {
        r = VLOG_ERR_TOO_BIG;
      } else {
        memcpy(out, &plain[i + 3], l);
        *len = l;
      }
      break;
    }
    i += 3u + l;
  }
  crypto_wipe(plain, n);
  return r;
}

vlog_result_t entry_fields(uint16_t id, entry_want_t *want, uint32_t count)
{
  /* Work on a copy of the request: the output buffers may overlap want[] itself
   * (an unprivileged caller could otherwise make one field rewrite the next
   * request's buffer address after the kernel checked it). */
  entry_want_t w[ENTRY_FIELDS_MAX];
  if (count > ENTRY_FIELDS_MAX) return VLOG_ERR_TOO_BIG;
  memcpy(w, want, count * sizeof(w[0]));
  for (uint32_t k = 0; k < count; k++) {
    w[k].len = 0;
    want[k].len = 0;
  }
  uint16_t n = 0;
  uint8_t type = 0;
  vlog_result_t r = vlog_get(id, &type, plain, sizeof(plain), &n);
  if (r != VLOG_OK) return r;
  for (uint32_t i = 0; i + 3u <= n;) {
    uint8_t t = plain[i];
    uint16_t l = (uint16_t)(plain[i + 1] | (plain[i + 2] << 8));
    if (i + 3u + l > n) break;
    if (hidden(type, t, (const void *)entry_fields)) {
      i += 3u + l;
      continue;
    }
    for (uint32_t k = 0; k < count; k++) {
      if (w[k].tag == t && w[k].out == NULL && w[k].max == 0u) {
        w[k].len = 1;                                     /* presence probe: nothing copied */
        continue;
      }
      if (w[k].tag == t && w[k].len == 0u && (l <= w[k].max || w[k].cut)) {
        uint16_t c = l <= w[k].max ? l : w[k].max;
        memcpy(w[k].out, &plain[i + 3], c);
        w[k].len = c;
      }
    }
    i += 3u + l;
  }
  crypto_wipe(plain, n);
  for (uint32_t k = 0; k < count; k++) want[k].len = w[k].len;
  return VLOG_OK;
}

bool entry_expires(uint16_t id, uint32_t *unix_s)
{
  uint8_t b[4];
  uint16_t l = 0;
  if (entry_field(id, FIELD_EXPIRES, b, sizeof(b), &l) != VLOG_OK || l != 4u) return false;
  uint32_t t = (uint32_t)b[0] | (uint32_t)b[1] << 8 | (uint32_t)b[2] << 16 | (uint32_t)b[3] << 24;
  if (t < ENTRY_EXPIRES_MIN || t > ENTRY_EXPIRES_MAX) return false;
  *unix_s = t;
  return true;
}

int32_t entry_expiry_days(uint32_t expires, uint32_t now)
{
  if (expires > now) return (int32_t)((expires - now + 86399u) / 86400u);
  return -1 - (int32_t)((now - expires) / 86400u);
}

const char *entry_type_name(uint8_t type)
{
  switch (type) {
    case ENTRY_PASSWORD: return "password";
    case ENTRY_TOTP:     return "totp";
    case ENTRY_NOTE:     return "note";
    case ENTRY_KEY:      return "key";
    case ENTRY_IDENTITY: return "identity";
    case ENTRY_CARD:     return "card";
    default:             return "?";
  }
}
