/* 64 KB RAM disk formatted as FAT12 with a README.TXT, used as the first
 * medium of the USB drive. Contents are lost at reset. The vault drive
 * (virtual FAT of vault files) will replace it. */
#ifndef RAMDISK_H
#define RAMDISK_H

#include "usb_msc.h"

#define RAMDISK_BLOCKS 128u   /* 64 KB */

/* Formats the disk and returns its block device. */
const msc_disk_t *ramdisk_init(void);

#endif /* RAMDISK_H */
