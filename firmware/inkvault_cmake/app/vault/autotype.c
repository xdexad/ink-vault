/* Manual typing, see autotype.h. */
#include "autotype.h"

#include <stdio.h>
#include <string.h>

#include "crypto.h"
#include "entries.h"
#include "otp_entry.h"
#include "vlog.h"

static const struct { uint8_t tag; const char *label; } id_fields[] = {
  { FIELD_ID_EMAIL, "e-mail" },     { FIELD_ID_PHONE, "phone" },       { FIELD_ID_GIVEN, "first name" },
  { FIELD_ID_FAMILY, "last name" }, { FIELD_ID_STREET, "street" },     { FIELD_ID_CITY, "city" },
  { FIELD_ID_POSTAL, "postal code" }, { FIELD_ID_COUNTRY, "country" }, { FIELD_ID_BIRTH, "birth date" },
  { FIELD_ID_NUMBER, "ID number" },
};

static bool has(uint16_t id, entry_field_t tag)
{
  char buf[ENTRY_FIELD_MAX];
  uint16_t l = 0;
  bool ok = entry_field(id, tag, buf, sizeof(buf), &l) == VLOG_OK && l > 0u;
  crypto_wipe(buf, sizeof(buf));
  return ok;
}

static void add(autotype_action_t *out, uint8_t max, uint8_t *n, uint8_t kind, uint8_t tag)
{
  if (*n < max) {
    out[*n].kind = kind;
    out[*n].tag = tag;
    (*n)++;
  }
}

uint8_t autotype_actions(uint16_t id, autotype_action_t *out, uint8_t max)
{
  uint8_t type = 0, n = 0;
  if (!vlog_exists(id, &type, NULL)) return 0;
  if (type == ENTRY_IDENTITY) {
    if (has(id, FIELD_ID_FULL) || has(id, FIELD_ID_GIVEN) || has(id, FIELD_ID_FAMILY)) add(out, max, &n, AT_FULL_NAME, 0);
    if (has(id, FIELD_ID_STREET) || has(id, FIELD_ID_CITY)) add(out, max, &n, AT_ADDRESS, 0);
    for (size_t i = 0; i < sizeof(id_fields) / sizeof(id_fields[0]); i++) {
      if (has(id, (entry_field_t)id_fields[i].tag)) add(out, max, &n, AT_FIELD, id_fields[i].tag);
    }
    return n;
  }
  bool user = has(id, FIELD_USER), pass = has(id, FIELD_PASSWORD);
  if (user && pass) add(out, max, &n, AT_LOGIN, 0);
  if (user) add(out, max, &n, AT_USER, 0);
  if (pass) add(out, max, &n, AT_PASS, 0);
  if (otp_entry_has_totp(id, NULL)) add(out, max, &n, AT_CODE, 0);
  return n;
}

const char *autotype_label(const autotype_action_t *a)
{
  switch (a->kind) {
    case AT_LOGIN:     return "user Tab pass Enter";
    case AT_USER:      return "user name";
    case AT_PASS:      return "password";
    case AT_CODE:      return "2FA code";
    case AT_FULL_NAME: return "full name";
    case AT_ADDRESS:   return "address (TAB)";
    default:
      for (size_t i = 0; i < sizeof(id_fields) / sizeof(id_fields[0]); i++) {
        if (id_fields[i].tag == a->tag) return id_fields[i].label;
      }
      return "?";
  }
}

/* Append field tag to out at *n (plus sep before it if out is not empty). */
static bool append(uint16_t id, entry_field_t tag, char sep, char *out, size_t max, size_t *n)
{
  char buf[ENTRY_FIELD_MAX];
  uint16_t l = 0;
  bool ok = entry_field(id, tag, buf, sizeof(buf), &l) == VLOG_OK;
  for (uint16_t k = 0; ok && k < l; k++) {                  /* a value never types a control key */
    if ((uint8_t)buf[k] < 0x20u || (uint8_t)buf[k] == 0x7Fu) ok = false;
  }
  if (ok && sep && *n + 1u <= max) out[(*n)++] = sep;
  if (ok && *n + l <= max) {
    memcpy(out + *n, buf, l);
    *n += l;
  } else {
    ok = false;
  }
  crypto_wipe(buf, sizeof(buf));
  return ok;
}

bool autotype_text(uint16_t id, const autotype_action_t *a, uint32_t unix_s, bool valid, char *out, size_t max,
                   size_t *len)
{
  size_t n = 0;
  bool ok = true;
  if (max > AUTOTYPE_TEXT_MAX) max = AUTOTYPE_TEXT_MAX;
  *len = 0;
  switch (a->kind) {
    case AT_LOGIN:
      ok = append(id, FIELD_USER, 0, out, max, &n) && append(id, FIELD_PASSWORD, '\t', out, max, &n);
      if (ok && n + 1u <= max) out[n++] = '\n'; else ok = false;
      break;
    case AT_USER:
      ok = append(id, FIELD_USER, 0, out, max, &n);
      break;
    case AT_PASS:
      ok = append(id, FIELD_PASSWORD, 0, out, max, &n);
      break;
    case AT_CODE: {
      uint32_t code;
      otp_entry_info_t inf;
      if (!valid || !otp_entry_code(id, unix_s, &code, &inf)) return false;
      int k = snprintf(out, max, "%0*lu", (int)inf.digits, (unsigned long)code);
      n = (k > 0 && (size_t)k < max) ? (size_t)k : 0u;
      break;
    }
    case AT_FULL_NAME:
      ok = append(id, FIELD_ID_FULL, 0, out, max, &n);
      if (ok && n == 0u) {
        ok = append(id, FIELD_ID_GIVEN, 0, out, max, &n);
        size_t before = n;
        if (ok) ok = append(id, FIELD_ID_FAMILY, ' ', out, max, &n);
        if (ok && n == before + 1u) n = before;                  /* no family name: drop the space */
        if (ok && n > 0u && out[0] == ' ') { memmove(out, out + 1, n - 1u); n--; }
      }
      break;
    case AT_ADDRESS:
      ok = append(id, FIELD_ID_STREET, 0, out, max, &n) && append(id, FIELD_ID_CITY, '\t', out, max, &n) &&
           append(id, FIELD_ID_POSTAL, '\t', out, max, &n) && append(id, FIELD_ID_COUNTRY, '\t', out, max, &n);
      break;
    case AT_FIELD:
      ok = a->tag >= FIELD_ID_GIVEN && a->tag <= FIELD_ID_NUMBER && append(id, (entry_field_t)a->tag, 0, out, max, &n);
      break;
    default:
      ok = false;
      break;
  }
  if (!ok || n == 0u) {
    crypto_wipe(out, max);
    return false;
  }
  *len = n;
  return true;
}
