/* Vault entries (TLV), see entries.h.
 * Record plaintext: repeated [tag u8][len u16 LE][value]. */
#include "entries.h"
#include "kernel.h"
#include "kconfirm.h"

#include <string.h>

#include "crypto.h"
#include "rtc_clock.h"
#include "secret_ram.h"

static uint8_t plain[VLOG_MAX_DATA] SECRET_RAM;
static uint8_t merged[VLOG_MAX_DATA] SECRET_RAM;
static uint16_t fresh_id;           /* the entry created last (entry_append) */

/* The current time as a FIELD_CHANGED value; false when the clock is not set. */
static bool stamp_now(uint8_t out[4])
{
  uint32_t t = 0;
  if (!rtc_clock_is_set() || !rtc_clock_get_unix(&t, NULL) || t < ENTRY_EXPIRES_MIN || t > ENTRY_EXPIRES_MAX)
    return false;
  out[0] = (uint8_t)t;
  out[1] = (uint8_t)(t >> 8);
  out[2] = (uint8_t)(t >> 16);
  out[3] = (uint8_t)(t >> 24);
  return true;
}

/* The list brings a password (len > 0) / gives FIELD_CHANGED itself. */
static const entry_field_desc_t *given(const entry_field_desc_t *fields, uint32_t count, uint8_t tag)
{
  for (uint32_t k = 0; k < count; k++)
    if (fields[k].tag == tag) return &fields[k];
  return NULL;
}

/* The application changes a stored entry only after the owner held B4 for exactly that entry
 * (kconfirm.h); pinning it or staging a new password (FIELD_PW_NEW, not used until confirmed) does
 * not need it, and neither does a new entry. */
static bool change_allowed(const void *fn, uint16_t id, const entry_field_desc_t *f, uint32_t n)
{
  if (id == 0u || !kernel_serving(fn)) return true;
  bool harmless = true;
  for (uint32_t k = 0; k < n; k++) {
    if (f[k].tag != FIELD_PINNED && f[k].tag != FIELD_PW_NEW) harmless = false;
  }
  return harmless || kconfirm_take(KC_OP_CHANGE, id);
}

vlog_result_t entry_write(uint16_t *id, entry_type_t type, const entry_field_desc_t *fields, uint32_t count)
{
  uint32_t n = 0;
  if (!change_allowed((const void *)entry_write, *id, fields, count)) return VLOG_ERR_LOCKED;
  const entry_field_desc_t *pw = given(fields, count, FIELD_PASSWORD);
  uint8_t when[4];
  bool stamp = pw && pw->len && !given(fields, count, FIELD_CHANGED) && stamp_now(when);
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
  if (stamp && n + 7u <= sizeof(plain)) {   /* a record too full for the date is saved without it */
    plain[n++] = FIELD_CHANGED;
    plain[n++] = 4u;
    plain[n++] = 0u;
    memcpy(&plain[n], when, 4u);
    n += 4u;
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
  if (r == VLOG_OK) {
    fresh_id = (*id == 0u) ? use : (use == fresh_id ? 0u : fresh_id);
    *id = use;
  }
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

  const entry_field_desc_t *pw = given(fields, count, FIELD_PASSWORD);
  bool new_pw = pw && pw->len && !given(fields, count, FIELD_CHANGED);   /* stamp unless it differs not */
  bool pw_gone = pw && pw->len == 0u;                       /* the password removed: its date goes too */
  if (!change_allowed((const void *)entry_update, *id, fields, count)) return VLOG_ERR_LOCKED;
  if (*id != 0u) {
    r = vlog_get(*id, &old_type, plain, sizeof(plain), &old);
    if (r != VLOG_OK) {
      crypto_wipe(plain, sizeof(plain));                     /* nothing left behind */
      return r;
    }
    for (uint32_t i = 0; new_pw && i + 3u <= old;) {          /* the same password again: not a change */
      uint16_t l = (uint16_t)(plain[i + 1] | (plain[i + 2] << 8));
      if (i + 3u + l > old) break;
      if (plain[i] == FIELD_PASSWORD && l == pw->len && crypto_equal(&plain[i + 3], pw->data, l)) new_pw = false;
      i += 3u + l;
    }
    /* keep the stored fields that are not given (the old stamp goes when the password changes) */
    for (uint32_t i = 0; i + 3u <= old;) {
      uint8_t t = plain[i];
      uint16_t l = (uint16_t)(plain[i + 1] | (plain[i + 2] << 8));
      if (i + 3u + l > old) break;
      bool keep = given(fields, count, t) == NULL && !((new_pw || pw_gone) && t == FIELD_CHANGED);
      if (keep && !put_field(&n, t, &plain[i + 3], l)) r = VLOG_ERR_TOO_BIG;
      i += 3u + l;
    }
  }
  for (uint32_t k = 0; k < count && r == VLOG_OK; k++) {
    if (fields[k].len != 0u && !put_field(&n, fields[k].tag, fields[k].data, fields[k].len)) r = VLOG_ERR_TOO_BIG;
  }
  uint8_t when[4];
  if (r == VLOG_OK && new_pw && stamp_now(when)) (void)put_field(&n, FIELD_CHANGED, when, 4u);   /* no room: no date */
  if (type == 0u) type = old_type;
  if (r == VLOG_OK && type == 0u) r = VLOG_ERR_NOT_FOUND;
  uint16_t use = *id;
  if (r == VLOG_OK && use == 0u) {
    use = vlog_new_id();
    if (use == 0u) r = VLOG_ERR_IDS;
  }
  if (r == VLOG_OK) r = vlog_put(use, type, merged, (uint16_t)n);
  if (r == VLOG_OK) {
    fresh_id = (*id == 0u) ? use : (use == fresh_id ? 0u : fresh_id);   /* a changed entry is no longer fresh */
    *id = use;
  }
  crypto_wipe(plain, old);
  crypto_wipe(merged, n);
  return r;
}

vlog_result_t entry_append(uint16_t id, uint8_t tag, const void *data, uint16_t len)
{
  if (tag != FIELD_NOTES || len == 0u) return VLOG_ERR_NOT_FOUND;   /* only the notes grow */
  if (kernel_serving((const void *)entry_append) && (id == 0u || id != fresh_id) && !kconfirm_take(KC_OP_CHANGE, id))
    return VLOG_ERR_LOCKED;
  uint16_t old = 0;
  uint8_t type = 0;
  vlog_result_t r = vlog_get(id, &type, plain, sizeof(plain), &old);
  if (r != VLOG_OK) {
    crypto_wipe(plain, sizeof(plain));
    return r;
  }
  if (type == ENTRY_KEY) r = VLOG_ERR_LOCKED;               /* smart-card keys: never over this path */
  uint32_t n = 0;
  uint16_t have = 0;
  const uint8_t *notes = NULL;
  for (uint32_t i = 0; r == VLOG_OK && i + 3u <= old;) {   /* every other field as it is, the notes last */
    uint8_t t = plain[i];
    uint16_t l = (uint16_t)(plain[i + 1] | (plain[i + 2] << 8));
    if (i + 3u + l > old) break;
    if (t == FIELD_NOTES) {
      notes = &plain[i + 3];
      have = l;
    } else if (!put_field(&n, t, &plain[i + 3], l)) {
      r = VLOG_ERR_TOO_BIG;
    }
    i += 3u + l;
  }
  if (r == VLOG_OK && ((uint32_t)have + len > ENTRY_NOTES_MAX || n + 3u + have + len > sizeof(merged))) r = VLOG_ERR_TOO_BIG;
  if (r == VLOG_OK) {
    uint16_t total = (uint16_t)(have + len);
    merged[n++] = FIELD_NOTES;
    merged[n++] = (uint8_t)total;
    merged[n++] = (uint8_t)(total >> 8);
    if (have) memcpy(&merged[n], notes, have);
    memcpy(&merged[n + have], data, len);
    n += total;
    r = vlog_put(id, type, merged, (uint16_t)n);
  }
  crypto_wipe(plain, old);
  crypto_wipe(merged, sizeof(merged));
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

bool entry_changed(uint16_t id, uint32_t *unix_s)
{
  uint8_t b[4];
  uint16_t l = 0;
  if (entry_field(id, FIELD_CHANGED, b, sizeof(b), &l) != VLOG_OK || l != 4u) return false;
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
    case ENTRY_PASSKEY:  return "passkey";
    default:             return "?";
  }
}
