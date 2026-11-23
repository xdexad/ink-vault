/* Vault entries (TLV), see entries.h.
 * Record plaintext: repeated [tag u8][len u16 LE][value]. */
#include "entries.h"

#include <string.h>

#include "crypto.h"

static uint8_t plain[VLOG_MAX_DATA];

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

vlog_result_t entry_field(uint16_t id, entry_field_t tag, void *out, uint16_t max, uint16_t *len)
{
  uint16_t n = 0;
  *len = 0;
  vlog_result_t r = vlog_get(id, NULL, plain, sizeof(plain), &n);
  if (r != VLOG_OK) return r;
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

const char *entry_type_name(uint8_t type)
{
  switch (type) {
    case ENTRY_PASSWORD: return "password";
    case ENTRY_TOTP:     return "totp";
    case ENTRY_NOTE:     return "note";
    case ENTRY_KEY:      return "key";
    default:             return "?";
  }
}
