/* Encrypted record log of the vault.
 *
 * Bank-2 pages 2..63. A record is
 *
 *   16 B  header   magic "IVR1", seq u32, id u16, type u8, flags u8, len u16, reserved u16
 *   12 B  nonce  ┐
 *  len B  ciphertext (AES-256-GCM with the vault key, AAD = header)   padded to 16 B
 *   16 B  tag    ┘
 *   16 B  commit   magic "DONE", seq u32, CRC-32(header + body), reserved
 *
 * written once and never modified. The newest seq of an id wins; a record
 * with VLOG_FLAG_DELETED is a tombstone. Ids are reused lowest-first, so
 * tombstones disappear when their id is used again.
 *
 * Garbage collection copies the current records of the page with the most
 * stale bytes verbatim (no decryption, works while locked) to a spare erased
 * page, then erases that page. One erased page is always kept in reserve.
 * Interrupted copies leave duplicates with the same seq, which are harmless.
 *
 * Transactions (restore): records written with VLOG_FLAG_STAGED do not
 * count until a commit record (id VLOG_ID_TXN, header field "reserved" = low
 * 16 bits of the transaction's first seq) follows them. The newest commit
 * record defines the entries: an entry record older than it counts only if
 * it is staged and belongs to that transaction (first seq <= seq < commit
 * seq); newer entry records count only if they are not staged. So a restore
 * cut short by a power loss leaves the old vault intact (its staged records
 * are ignored and later collected), and a committed restore replaces every
 * entry at once. Audit and system records are never staged.
 *
 * Plaintext metadata (id, type, length, seq) is visible in a flash dump;
 * titles, user names, passwords etc. are inside the ciphertext. */
#ifndef VLOG_H
#define VLOG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define VLOG_MAX_IDS      514u    /* ids 1..513 */
#define VLOG_ID_PAIR      513u    /* device record: keys of paired computers (link_pairs.c) */
#define VLOG_ID_TXN       512u    /* transaction commit record (restore): never an entry */
#define VLOG_ID_SYSTEM    511u    /* device record (backup key): never an entry */
#define VLOG_ID_ENTRY_END 447u    /* entries 1..446; 447..510 = audit ring (audit.h) */
#define VLOG_TYPE_SYSTEM  0xB0u
#define VLOG_TYPE_TXN     0xB1u
#define VLOG_TYPE_PAIR    0xB2u
#define VLOG_MAX_DATA     4000u   /* plaintext bytes per record */

#define VLOG_FLAG_DELETED 0x01u
#define VLOG_FLAG_STAGED  0x02u   /* written inside a transaction */

typedef enum {
  VLOG_OK = 0,
  VLOG_ERR_LOCKED,     /* needs the vault key */
  VLOG_ERR_NOT_FOUND,
  VLOG_ERR_FULL,       /* no space even after garbage collection */
  VLOG_ERR_TOO_BIG,
  VLOG_ERR_FLASH,
  VLOG_ERR_CRYPTO,     /* RNG / AES error while writing */
  VLOG_ERR_IDS,        /* no free id */
  VLOG_ERR_AUTH,       /* record failed authentication (wrong key / tampered) */
} vlog_result_t;

typedef struct {
  uint32_t records;        /* current (live) records */
  uint32_t tombstones;
  uint32_t live_bytes;
  uint32_t stale_bytes;
  uint32_t free_bytes;     /* in partially used + erased pages */
  uint32_t erased_pages;
  uint32_t gc_runs;
  uint32_t seq;            /* last record seq */
  uint32_t entry_gen;      /* changes whenever an entry record changes (audit / system writes leave it) */
  uint32_t bad_records;    /* torn / corrupt records seen by the scan */
  uint32_t txn_seq;        /* seq of the newest restore commit (0 = none) */
  uint32_t staged;         /* staged records of the open transaction */
} vlog_stats_t;

/* Rebuild the RAM index from flash (boot, after create/wipe). */
void vlog_scan(void);
/* Forget everything (after vault wipe). */
void vlog_reset(void);

/* Entry ids are 1..VLOG_ID_ENTRY_END-1: every function below except the
 * vlog_sys_* / vlog_audit_* ones ignores the audit ring and the system record. */

/* Allocate the lowest unused id (0 if none). */
uint16_t vlog_new_id(void);
bool vlog_exists(uint16_t id, uint8_t *type, uint16_t *len);
/* Write a new version of id (vault must be unlocked). */
vlog_result_t vlog_put(uint16_t id, uint8_t type, const void *data, uint16_t len);
/* Decrypt the current version of id into buf (max bytes); *len = size. */
vlog_result_t vlog_get(uint16_t id, uint8_t *type, void *buf, uint16_t max, uint16_t *len);
vlog_result_t vlog_delete(uint16_t id);
/* Iterate current records: returns the next id > after, 0 at the end. */
uint16_t vlog_next(uint16_t after);
/* The system record (VLOG_ID_SYSTEM), encrypted like an entry. */
/* Audit ring records (ids VLOG_ID_ENTRY_END..VLOG_ID_SYSTEM-1), encrypted like an entry. */
vlog_result_t vlog_audit_put(uint16_t id, uint8_t type, const void *data, uint16_t len);
vlog_result_t vlog_audit_get(uint16_t id, uint8_t *type, void *buf, uint16_t max, uint16_t *len);
/* The id in [first, first + count) whose current record was written last (highest sequence number;
 * garbage collection keeps it), 0 if none. Reads only the index, nothing is decrypted. */
uint16_t vlog_newest(uint16_t first, uint16_t count);
vlog_result_t vlog_sys_put(const void *data, uint16_t len);
vlog_result_t vlog_sys_get(void *buf, uint16_t max, uint16_t *len);
bool vlog_sys_exists(void);
vlog_result_t vlog_sys_delete(void);
/* Device records (VLOG_ID_SYSTEM, VLOG_ID_PAIR): never entries, never in a backup or a restore.
 * exists() works while locked (metadata only). */
vlog_result_t vlog_dev_put(uint16_t id, const void *data, uint16_t len);
vlog_result_t vlog_dev_get(uint16_t id, void *buf, uint16_t max, uint16_t *len);
bool vlog_dev_exists(uint16_t id);
vlog_result_t vlog_dev_delete(uint16_t id);
/* Transaction that replaces all entries (restore). Begin, put every entry
 * of the new set (each id once), commit. Until the commit the old entries
 * stay as they are on flash; abort (or a reset) drops the staged records.
 * Needs room for the old and the new set at the same time. */
vlog_result_t vlog_txn_begin(void);
vlog_result_t vlog_txn_put(uint16_t id, uint8_t type, const void *data, uint16_t len);
vlog_result_t vlog_txn_commit(void);
void vlog_txn_abort(void);
bool vlog_txn_active(void);
/* Test: stop vlog_txn_commit() just before it writes the commit record, as a power cut would. */
void vlog_txn_test_cut(bool on);

/* Force one garbage collection round (test). */
vlog_result_t vlog_gc(void);

void vlog_get_stats(vlog_stats_t *st);
uint32_t vlog_debug_offset(uint16_t id);
void vlog_debug_dump(uint16_t id, void (*print)(const char *fmt, ...));
const char *vlog_result_name(vlog_result_t r);

#endif /* VLOG_H */
