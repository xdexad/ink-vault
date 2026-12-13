/* Vault entries on top of the record log: a small TLV field list inside
 * each encrypted record. Field values are byte strings (UTF-8 text for
 * titles etc.). Secrets are never printed; the console can only type them
 * through the USB keyboard. */
#ifndef ENTRIES_H
#define ENTRIES_H

#include <stdbool.h>
#include <stdint.h>

#include "vlog.h"

typedef enum {
  ENTRY_PASSWORD = 1,
  ENTRY_TOTP = 2,
  ENTRY_NOTE = 3,
  ENTRY_KEY = 4,
  ENTRY_IDENTITY = 5,   /* identity profile (personal / work) for form filling */
  ENTRY_CARD = 6,       /* payment card (holder, number, expiry; never a CVV) */
  ENTRY_PASSKEY = 7,    /* FIDO2 discoverable credential (fido_auth.c writes it; nothing secret, never in a backup) */
} entry_type_t;

typedef enum {
  FIELD_TITLE = 1,
  FIELD_USER = 2,
  FIELD_PASSWORD = 3,
  FIELD_URL = 4,
  FIELD_NOTES = 5,
  FIELD_AUTOTYPE = 6,
  FIELD_TOTP_SECRET = 7,
  FIELD_TOTP_DIGITS = 8,
  FIELD_TOTP_PERIOD = 9,
  FIELD_TOTP_ALGO = 10,
  FIELD_PW_NEW = 11,       /* generated new password, typed but not confirmed yet (secret) */
  FIELD_PW_OLD = 12,       /* the password before the last confirmed change (secret) */
  FIELD_EXPIRES = 13,      /* u32 LE unix UTC seconds, 2000..2100 (public) */
  FIELD_PINNED = 14,       /* u8 1: shown at the top of the entry list (public; absent = not pinned) */
  FIELD_CHANGED = 15,      /* u32 LE unix UTC seconds: the password was last set then (public; written by the
                            * device itself when a write brings a new password and the clock is set) */
  /* identity profile (ENTRY_IDENTITY); 41 / 42 are treated as secrets */
  FIELD_ID_GIVEN = 32,
  FIELD_ID_FAMILY = 33,
  FIELD_ID_FULL = 34,
  FIELD_ID_STREET = 35,
  FIELD_ID_CITY = 36,
  FIELD_ID_POSTAL = 37,
  FIELD_ID_COUNTRY = 38,
  FIELD_ID_PHONE = 39,
  FIELD_ID_EMAIL = 40,
  FIELD_ID_BIRTH = 41,
  FIELD_ID_NUMBER = 42,
  FIELD_ID_PROFILE = 43,   /* u8: 1 personal, 2 work */
  /* payment card (ENTRY_CARD); the number is a secret, only its last 4 digits are ever shown */
  FIELD_CARD_HOLDER = 44,
  FIELD_CARD_NUMBER = 45,  /* 12..19 digits, Luhn-checked on PUT */
  FIELD_CARD_EXPIRY = 46,  /* "MM/YY" */
  FIELD_CARD_LAST4 = 47,   /* virtual: GET answers it (computed), never stored or accepted in PUT */
  /* passkey (ENTRY_PASSKEY): relying-party id (text), user handle (bytes), credential id (bytes) */
  FIELD_FIDO_RP = 48,
  FIELD_FIDO_UID = 49,
  FIELD_FIDO_CRED = 50,
} entry_field_t;

#define ENTRY_FIELD_MAX 255u   /* bytes per field in the console helpers */

#define ENTRY_EXPIRES_MIN 946684800uL     /* 2000-01-01 */
#define ENTRY_EXPIRES_MAX 4102444800uL    /* 2100-01-01 */
#define ENTRY_EXPIRY_SOON_DAYS 7          /* "!" marker below this */
#define ENTRY_EXPIRY_NONE 0x7FFF          /* expiry_days(): no date, or the clock is not valid */

/* The entry's expiry date (false: none or malformed). */
bool entry_expires(uint16_t id, uint32_t *unix_s);
/* Days left, rounded up (1 = less than a day left); expired: -1 - whole days since (-1 = today). */
int32_t entry_expiry_days(uint32_t expires, uint32_t now);

typedef struct {
  uint8_t tag;
  uint16_t len;
  const void *data;
} entry_field_desc_t;

#define ENTRY_PW_OLD_DAYS 365u            /* the password check calls a password older than this "old" */

/* When the entry's password was last set (false: unknown). */
bool entry_changed(uint16_t id, uint32_t *unix_s);

/* Create (id = 0) or replace (id != 0) an entry from a field list. A password in the list stamps
 * FIELD_CHANGED with the current time (clock set) unless the list gives FIELD_CHANGED itself (kernel
 * callers only: the kernel call refuses the tag from application code). A record with no room left for
 * the 7 date bytes is saved without the date. */
vlog_result_t entry_write(uint16_t *id, entry_type_t type, const entry_field_desc_t *fields, uint32_t count);
/* Create (*id = 0) or update an entry. For an existing entry each given
 * field replaces the stored field with the same tag, a field with len 0
 * removes it, all other stored fields stay (so a host can change the title
 * without knowing the password). type 0 keeps the stored type. A password that
 * differs from the stored one stamps FIELD_CHANGED (now; dropped when the clock is
 * not set, or when the record has no room left for it) unless the list gives FIELD_CHANGED itself
 * (kernel callers only). */
vlog_result_t entry_update(uint16_t *id, uint8_t type, const entry_field_desc_t *fields, uint32_t count);

/* Long notes (link v6 APPEND): add len bytes to the notes (FIELD_NOTES) of the entry made last, so a
 * note longer than one request (a key file) is stored in pieces. The application may append only to
 * the entry it created last (adding to it is the same as having created it whole); anything else needs
 * the owner's CHANGE hold like entry_update. The notes grow to ENTRY_NOTES_MAX at most. */
#define ENTRY_NOTES_MAX 3900u   /* a record holds 4000 bytes: title and a few small fields fit beside */
vlog_result_t entry_append(uint16_t id, uint8_t tag, const void *data, uint16_t len);
/* One decryption: bit (1 << tag) set for every stored field, and the title
 * (truncated to max bytes, not NUL-terminated; title may be NULL). */
vlog_result_t entry_summary(uint16_t id, uint32_t *tags, char *title, uint16_t max, uint16_t *tlen);
/* Several fields with one decryption: for each want, len = field length (0 if absent; a field longer
 * than max gives 0, or its first max bytes with cut set). out NULL with max 0 is a presence probe:
 * len 1 when the field exists, nothing is copied (the list's 2FA mark without reading the secret). */
typedef struct {
  uint8_t tag;
  void *out;
  uint16_t max;
  uint16_t len;
  bool cut;
} entry_want_t;
#define ENTRY_FIELDS_MAX 16u   /* wants per call */
vlog_result_t entry_fields(uint16_t id, entry_want_t *want, uint32_t count);
/* Read one field of an entry; *len = 0 if absent. */
vlog_result_t entry_field(uint16_t id, entry_field_t tag, void *out, uint16_t max, uint16_t *len);
const char *entry_type_name(uint8_t type);

#endif /* ENTRIES_H */
