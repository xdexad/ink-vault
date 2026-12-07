/* 64 KB RAM disk formatted as FAT12 with a README.TXT, used as the first
 * medium of the USB drive. Contents are lost at reset and on lock.
 *
 * The drive is a vault drive — the medium is present only while the
 * vault is UNLOCKED (the USB function stays enumerated: the host sees a card
 * reader without a card). ramdisk_gate_poll() inserts it after an unlock
 * (freshly formatted) and ejects it on any other state; vault_lock() ejects
 * it before the keys are wiped (vault_lock_hook), then the disk is wiped.
 * The block callbacks refuse reads/writes unless the vault is unlocked. */
#ifndef RAMDISK_H
#define RAMDISK_H

#include "usb_msc.h"

#define RAMDISK_BLOCKS 128u   /* 64 KB */

/* Formats the disk and returns its block device (medium not present yet). */
const msc_disk_t *ramdisk_init(void);
/* Main loop: medium present only while the vault is unlocked. */
void ramdisk_gate_poll(void);
/* Console (development builds): eject until the next unlock; insert only while unlocked. */
void ramdisk_hide(void);
bool ramdisk_show(void);
const char *ramdisk_gate_state(void);

#endif /* RAMDISK_H */
