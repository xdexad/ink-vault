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
} entry_field_t;

#define ENTRY_FIELD_MAX 255u   /* bytes per field in the console helpers */

typedef struct {
  uint8_t tag;
  uint16_t len;
  const void *data;
} entry_field_desc_t;

/* Create (id = 0) or replace (id != 0) an entry from a field list. */
vlog_result_t entry_write(uint16_t *id, entry_type_t type, const entry_field_desc_t *fields, uint32_t count);
/* Read one field of an entry; *len = 0 if absent. */
vlog_result_t entry_field(uint16_t id, entry_field_t tag, void *out, uint16_t max, uint16_t *len);
const char *entry_type_name(uint8_t type);

#endif /* ENTRIES_H */
