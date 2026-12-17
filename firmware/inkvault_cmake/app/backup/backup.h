/* Portable encrypted backup.
 *
 * The backup key comes from six words of the EFF large list that the device
 * generates and shows once (the owner writes them on paper):
 *
 *   BK = PBKDF2-HMAC-SHA256(words joined by single spaces, salt, iterations, 32 bytes)
 *
 * The device keeps BK, salt and iterations in the vault's system record
 * (encrypted with the vault key), so later backups need no words. A backup
 * file is a header followed by records of a STREAM-style AES-256-GCM
 * construction; the host only ever sees ciphertext. Restoring on another
 * device asks for the words on that device.
 *
 * Only one operation runs at a time (one KDF context, one transfer). */
#ifndef BACKUP_H
#define BACKUP_H

#include <stdbool.h>
#include <stdint.h>

#define BACKUP_WORDS        6u
#define BACKUP_WORD_COUNT   7776u        /* EFF large list */
#define BACKUP_SALT_LEN     16u
#define BACKUP_ITERATIONS   100000u
#define BACKUP_HDR_LEN      60u          /* header incl. key check */
#define BACKUP_CHUNK        192u         /* plaintext bytes per record (max) */
#define BACKUP_REC_MAX      (2u + BACKUP_CHUNK + 16u)
#define BACKUP_REC_LAST     0x01u        /* record flag: end of the stream */
#define BACKUP_RESTORE_MERGE 0x01u       /* restore option byte after the header: merge instead of replace */

typedef enum {
  BACKUP_OK = 0,
  BACKUP_ERR_NO_KEY,     /* no backup words set up on this device */
  BACKUP_ERR_LOCKED,
  BACKUP_ERR_FORMAT,     /* not a backup header / record / bad order */
  BACKUP_ERR_AUTH,       /* wrong key or tampered data */
  BACKUP_ERR_STATE,      /* no transfer running / wrong step */
  BACKUP_ERR_VAULT,      /* flash, vault full, crypto */
} backup_result_t;

/* ---- words and key ---------------------------------------------------- */

/* Six uniformly random word numbers (0..7775) from the TRNG. */
bool backup_words_new(uint16_t idx[BACKUP_WORDS]);
/* "word word ..." (NUL-terminated, max 6 * 9 + 5 + 1 bytes). */
bool backup_words_phrase(const uint16_t idx[BACKUP_WORDS], char out[64]);

bool backup_key_exists(void);
/* Start deriving a new key from the words (fresh salt); poll backup_kdf_step,
 * then backup_key_store() writes it to the vault. */
bool backup_setup_start(const uint16_t idx[BACKUP_WORDS]);
backup_result_t backup_key_store(void);

/* Incremental PBKDF2 (one context): about budget_ms of work per call.
 * Returns 1 when done, 0 while running, -1 on a crypto error. */
int backup_kdf_step(uint32_t budget_ms);
uint8_t backup_kdf_percent(void);
bool backup_kdf_running(void);
void backup_kdf_abort(void);

/* ---- export ------------------------------------------------------------ */

/* Count of entries a backup would hold now. */
uint16_t backup_entry_count(void);          /* entries a backup would hold (no ENTRY_KEY) */
bool backup_device_has_key(void);           /* an ENTRY_KEY record exists (a restore deletes it) */
/* Begin an export (vault unlocked, key present): header out. */
backup_result_t backup_export_begin(uint32_t created_unix, uint8_t hdr[BACKUP_HDR_LEN]);
/* Record number index (0, 1, ... in order; the last one may be asked
 * again). *last = it carries BACKUP_REC_LAST. */
backup_result_t backup_export_next(uint32_t index, uint8_t *out, uint16_t *len, bool *last);
bool backup_export_active(void);

/* ---- restore ----------------------------------------------------------- */

typedef struct {
  uint32_t iterations;
  uint32_t created;
  uint16_t entries;
  uint8_t fw_major, fw_minor;
  uint8_t merge;                         /* 1: merge (the option byte after the header) */
} backup_info_t;

/* Parse a header (optionally followed by one option byte, BACKUP_RESTORE_MERGE) and start a restore
 * (nothing changes yet). */
backup_result_t backup_restore_begin(const uint8_t *hdr, uint16_t len, backup_info_t *info);
/* Use the key stored on this device if the backup was made with it. */
bool backup_restore_use_stored_key(void);
/* Derive the key from the words entered on the device: start, poll
 * backup_kdf_step, then backup_restore_check_key (false = wrong words). */
bool backup_restore_kdf_start(const uint16_t idx[BACKUP_WORDS]);
bool backup_restore_check_key(void);
bool backup_restore_has_key(void);
/* pass 0 checks every record, pass 1 (only after a complete pass 0)
 * replaces all entries with the backup: its entries are staged and switched
 * on together by one commit record when the last record is in, so a power
 * cut, a lock or an error before that leaves the old entries untouched. Records in order from 0; the last
 * one may be sent again. *done = pass finished; *count = entries so far.
 * Merge: pass 1 adds each backup entry that has no identical twin here (same type and contents) under a new
 * id, one by one; nothing is deleted or changed, the device's own backup words stay. An interrupted merge
 * keeps what it added, and running it again adds only the rest. *count = entries added. */
backup_result_t backup_restore_record(uint8_t pass, uint32_t index, const uint8_t *rec, uint16_t len,
                                      bool *done, uint16_t *count);
bool backup_restore_active(void);

/* Forget every transfer and key material in RAM (lock, cancel). */
void backup_abort(void);

const char *backup_result_name(backup_result_t r);

#endif /* BACKUP_H */
