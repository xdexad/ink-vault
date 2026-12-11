/* See put_scan.h. Runs unprivileged: no access to static RAM, peripherals or the vault. */
#include "put_scan.h"

#include "entries.h"
#include "fill_policy.h"
#include "otp.h"

static uint16_t get16(const uint8_t *p) { return (uint16_t)(p[0] | (p[1] << 8)); }

/* A typed value never holds a control byte (Enter, Tab, Backspace, Esc ...). */
static bool printable(const uint8_t *v, uint8_t len)
{
  for (uint8_t i = 0; i < len; i++) if (v[i] < 0x20u || v[i] == 0x7Fu) return false;
  return true;
}

bool put_field_ok(uint8_t tag, const uint8_t *v, uint8_t len)
{
  /* removing a field; a title is required; the pending / previous passwords and the change date are
   * device-only (FIELD_CHANGED is stamped by the device, never given by a computer) */
  if (len == 0u)
    return tag != FIELD_TITLE && tag != FIELD_PW_NEW && tag != FIELD_PW_OLD && tag != FIELD_CARD_LAST4 &&
           tag != FIELD_CHANGED;
  switch (tag) {
    case FIELD_TITLE:       return len <= 64u;
    case FIELD_USER:
    case FIELD_PASSWORD:    return printable(v, len);
    case FIELD_URL:
    case FIELD_NOTES:
    case FIELD_AUTOTYPE:    return true;
    case FIELD_TOTP_SECRET: return len >= 10u && len <= OTP_SECRET_MAX;
    case FIELD_TOTP_DIGITS: return len == 1u && v[0] >= 6u && v[0] <= 8u;
    case FIELD_TOTP_PERIOD: return len == 2u && get16(v) >= 10u && get16(v) <= 300u;
    case FIELD_TOTP_ALGO:   return len == 1u && v[0] <= OTP_SHA512;
    case FIELD_ID_PROFILE:  return len == 1u && v[0] >= 1u && v[0] <= 2u;
    case FIELD_CARD_HOLDER: return len <= 64u && printable(v, len);                /* payment card */
    case FIELD_CARD_NUMBER: return fill_card_number_ok((const char *)v, len);     /* digits + Luhn */
    case FIELD_CARD_EXPIRY: return fill_card_expiry_ok((const char *)v, len);     /* "MM/YY" */
    case FIELD_PINNED:      return len == 1u && v[0] == 1u;                       /* remove it to unpin */
    case FIELD_EXPIRES: {   /* exactly 4 bytes, 2000-01-01 .. 2100-01-01 */
      if (len != 4u) return false;
      uint32_t t = (uint32_t)v[0] | (uint32_t)v[1] << 8 | (uint32_t)v[2] << 16 | (uint32_t)v[3] << 24;
      return t >= ENTRY_EXPIRES_MIN && t <= ENTRY_EXPIRES_MAX;
    }
    default:                return tag >= FIELD_ID_GIVEN && tag <= FIELD_ID_NUMBER && len <= 64u && printable(v, len);
  }
}

uint32_t put_scan(void *arg)
{
  put_scan_t *sc = (put_scan_t *)arg;
  const uint8_t *p = sc->in;
  uint16_t len = sc->len;
  uint32_t seen = 0;                  /* tags 0..31 */
  uint16_t seen_ext = 0;              /* tags 32..47 */
  sc->count = 0;
  sc->gen = 0;
  if (len < 3u || len > LINK_MAX_PAYLOAD) return LINK_ERR_LENGTH;
  if (p[2] == ENTRY_KEY || p[2] > ENTRY_CARD) return LINK_ERR_VALUE;
  for (uint16_t i = 3; i < len;) {
    if (i + 2u > len) return LINK_ERR_LENGTH;
    uint8_t tag = p[i], l = p[i + 1];
    if (i + 2u + l > len) return LINK_ERR_LENGTH;
    if (tag == LINK_FIELD_GEN_PASSWORD) {
      if (l != 0u || sc->gen) return LINK_ERR_VALUE;
      sc->gen = 1u;
    } else {
      uint32_t bit = (tag < 32u) ? 1uL << tag : 0u;
      uint16_t ibit = (tag >= 32u && tag < 48u) ? (uint16_t)(1u << (tag - 32u)) : 0u;
      if (!put_field_ok(tag, &p[i + 2], l) || sc->count >= PUT_MAX_FIELDS || (seen & bit) || (seen_ext & ibit)) {
        return LINK_ERR_VALUE;
      }
      seen |= bit;
      seen_ext |= ibit;
      sc->tag[sc->count] = tag;
      sc->flen[sc->count] = l;
      sc->off[sc->count] = (uint16_t)(i + 2u);
      sc->count++;
    }
    i = (uint16_t)(i + 2u + l);
  }
  return LINK_OK;
}
