/* See otp_entry.h. Defaults: SHA1, 6 digits, 30 s. */
#include "otp_entry.h"

#include "crypto.h"
#include "entries.h"

static bool load(uint16_t id, uint8_t *secret, uint16_t *slen, otp_entry_info_t *info)
{
  uint8_t v[2];
  uint16_t l;
  if (entry_field(id, FIELD_TOTP_SECRET, secret, OTP_SECRET_MAX, slen) != VLOG_OK || *slen == 0u) return false;
  info->digits = 6;
  info->period = 30;
  info->algo = OTP_SHA1;
  if (entry_field(id, FIELD_TOTP_DIGITS, v, 1, &l) == VLOG_OK && l == 1u) info->digits = v[0];
  if (entry_field(id, FIELD_TOTP_PERIOD, v, 2, &l) == VLOG_OK && l == 2u) info->period = (uint16_t)(v[0] | (v[1] << 8));
  if (entry_field(id, FIELD_TOTP_ALGO, v, 1, &l) == VLOG_OK && l == 1u) info->algo = (otp_algo_t)v[0];
  return info->period != 0u;
}

bool otp_entry_has_totp(uint16_t id, otp_entry_info_t *info)
{
  uint8_t secret[OTP_SECRET_MAX];
  uint16_t slen = 0;
  otp_entry_info_t tmp;
  bool ok = load(id, secret, &slen, info ? info : &tmp);
  crypto_wipe(secret, sizeof(secret));
  return ok;
}

bool otp_entry_code(uint16_t id, uint64_t t, uint32_t *code, otp_entry_info_t *info)
{
  uint8_t secret[OTP_SECRET_MAX];
  uint16_t slen = 0;
  otp_entry_info_t tmp;
  otp_entry_info_t *p = info ? info : &tmp;
  bool ok = load(id, secret, &slen, p) && otp_totp(secret, slen, t, p->period, p->digits, p->algo, code);
  crypto_wipe(secret, sizeof(secret));
  return ok;
}
