/* Audit log of fills: what the device typed or refused, never a secret.
 *
 * Records live in the encrypted record log (vlog) as a ring of AUDIT_SLOTS reserved ids
 * (AUDIT_ID_FIRST .. VLOG_ID_SYSTEM - 1), invisible to entry listings and backups. Each record
 * carries a running number; the newest overwrites the oldest. Needs the vault key: nothing is
 * logged (or read) while the vault is locked.
 *
 * Record (also the AUDIT_READ wire format, little endian):
 *   no u32, time u32 (unix, UTC), flags u8 (bit0 time valid), result u8, reason u8, kind u8,
 *   step u8, n u8, types[n] u8, done u16, dlen u8 + domain, tlen u8 + title, nlen u8 + note
 */
#ifndef AUDIT_H
#define AUDIT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "vlog.h"

#define AUDIT_SLOTS       64u
#define AUDIT_ID_FIRST    VLOG_ID_ENTRY_END                /* 447: entries use ids below */
#define AUDIT_REC_MAX     200u
#define AUDIT_DOMAIN_MAX  100u
#define AUDIT_TITLE_MAX   40u
#define AUDIT_NOTE_MAX    32u
#define AUDIT_TYPES_MAX   16u

typedef enum {
  AUDIT_TYPED = 1,      /* every field typed */
  AUDIT_PARTIAL,        /* some fields typed (done mask), then the fill ended (note says why) */
  AUDIT_NOTHING,        /* allowed, but nothing typed */
  AUDIT_REFUSED,        /* the owner refused / cancelled (reason) */
  AUDIT_BLOCKED,        /* look-alike / high risk: title = the entry it imitates */
  AUDIT_NOENTRY,        /* no entry bound to the domain */
  AUDIT_TIMEOUT,        /* nobody answered on the device */
  AUDIT_STEP,           /* next page of a flow grant (done = fields announced on it) */
  AUDIT_MOVED,          /* the sign-in went to another host (domain = the new host) */
  AUDIT_MANUAL,         /* typed from the device menu without a computer request */
  AUDIT_PW_SAVED,       /* the owner confirmed the new password, it replaced the old one */
  AUDIT_PW_KEPT,        /* the owner said the site did not take it, the old one stays */
  AUDIT_IMPORT,         /* an import grant ended: title "k of n added", note why it ended */
} audit_result_t;

typedef struct {
  uint32_t no, time;
  bool time_valid;
  uint8_t result, reason, kind, step, n;
  uint8_t types[AUDIT_TYPES_MAX];
  uint16_t done;
  char domain[AUDIT_DOMAIN_MAX + 1u];
  char title[AUDIT_TITLE_MAX + 1u];
  char note[AUDIT_NOTE_MAX + 1u];
} audit_rec_t;

/* Append one record (silently nothing while locked or on a flash error). */
void audit_add(uint8_t result, uint8_t reason, uint8_t kind, const char *domain, const char *title,
               const uint8_t *types, uint8_t n, uint16_t done, uint8_t step, const char *note);
/* Number of the newest record, 0 = none (or locked). */
uint32_t audit_last(void);
/* Raw record bytes of number no (wire format); 0 if missing / overwritten / locked. */
size_t audit_raw(uint32_t no, uint8_t *buf, size_t max);
bool audit_get(uint32_t no, audit_rec_t *r);
bool audit_decode(const uint8_t *b, size_t len, audit_rec_t *r);
const char *audit_result_name(uint8_t result);

#endif
