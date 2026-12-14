/* The vault drive: a read-only FAT12 volume generated on the fly, the medium of the USB drive (usb_msc.h).
 * It replaces the earlier 64 KB RAM disk; nothing of it is stored, every sector is computed when the computer
 * reads it.
 *
 * Present only while the vault is UNLOCKED (the USB function stays enumerated: the computer sees a card reader
 * without a card). vdrive_poll() inserts it after an unlock and ejects it on any other state; vault_lock()
 * ejects it before the keys are wiped (vault_lock_hook). Files on it:
 *
 *   README.TXT   what the drive is (fixed text)
 *   FILES.TXT    the vault files the drive can show, by name, and whether they are shown
 *   <name>       one file per vault file, only after the owner allowed it on the device (menu -> drive files,
 *                hold B4) and until the vault locks or the owner hides them again
 *
 * The computer may write: written sectors stay in the secret RAM (OVL_SLOTS sectors, wiped on every eject) and
 * reads return them. When the writes stop, a new file in the root directory of at most ENTRY_NOTES_MAX bytes is
 * offered to the owner (vdrive_incoming); saving it makes a vault file (a note bound to file:<name>). Either way
 * the medium is then re-inserted, so the computer sees the vault's view again. Nothing written reaches the
 * vault without the owner.
 *
 * A vault file is a note entry whose binding (URL field) is "file:<name>": its notes are the file's content
 * (up to ENTRY_NOTES_MAX bytes), <name> its long file name (letters, digits, ". _ - +", at most VDRIVE_NAME_MAX
 * characters). A VPN profile stored as a note with the binding "file:office.ovpn" appears as office.ovpn.
 *
 * Content is decrypted only when a sector of that file is read, into a one-file cache in the secret RAM that is
 * wiped on eject, lock and hide. A change of the entries while the files are shown re-inserts the medium, so
 * the computer reads the new state. Finding the vault files reads every entry once: that scan runs in slices
 * from the main loop. */
#ifndef VDRIVE_H
#define VDRIVE_H

#include <stdbool.h>
#include <stdint.h>

#include "usb_msc.h"
#include "vlog.h"

#define VDRIVE_BLOCKS   2048u   /* 1 MB volume */
#define VDRIVE_FILES    20u     /* vault files listed at most */
#define VDRIVE_NAME_MAX 40u

/* The block device (medium not present yet). */
const msc_disk_t *vdrive_init(void);
/* Main loop (every millisecond): presence follows the vault state; scan and re-insert work in slices. */
void vdrive_poll(void);
/* The owner allowed the vault files (after a B4 hold): shown until lock or vdrive_files_hide(). */
void vdrive_files_show(void);
void vdrive_files_hide(void);
bool vdrive_files_shown(void);
/* Vault files found by the last scan (-1 while scanning). */
int vdrive_file_count(void);
/* The i-th of them (0-based): entry id, content size and file name. false past the end or while scanning. */
bool vdrive_file(uint8_t i, uint16_t *id, uint16_t *size, char name[VDRIVE_NAME_MAX + 1u]);
/* A file the computer wrote and the owner has not decided on: name (cleaned to the vault's rules), size;
 * too_big when it cannot be a vault file. */
bool vdrive_incoming(char name[VDRIVE_NAME_MAX + 1], uint16_t *size, bool *too_big);
/* Save it as a vault file (a note bound to file:<name>), or drop it; both re-insert the medium. */
vlog_result_t vdrive_incoming_save(uint16_t *id);
void vdrive_incoming_drop(void);
/* Console: sectors written, writes refused (overlay full, locked), overlay slots in use. */
void vdrive_write_stats(uint32_t *writes, uint32_t *refused, uint32_t *slots);
/* Console (development builds): eject until the next unlock; insert only while unlocked. */
void vdrive_hide(void);
bool vdrive_show(void);
const char *vdrive_state(void);
/* Console (development builds): one sector as the computer would read it, and how long it took. */
bool vdrive_read_test(uint32_t lba, uint8_t buf[512], uint32_t *us);
/* Console: the entries' generation now, of what the computer was given, of the last scan. */
void vdrive_gens(uint32_t *now, uint32_t *shown, uint32_t *have);
/* Console: ms since the last re-insert's eject; ms after it the computer saw it and it was inserted (+1, 0 = not
 * yet); re-insert ejects; inserts without one; re-insert pending. */
void vdrive_reinsert_times(uint32_t t[6]);

#endif /* VDRIVE_H */
