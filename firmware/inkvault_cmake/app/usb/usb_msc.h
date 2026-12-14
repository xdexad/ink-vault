/* USB Mass Storage (bulk-only transport, SCSI transparent command set),
 * one LUN. The medium is a block device given by msc_disk_t; it can be
 * "removed" and "inserted" at run time (the host sees a card reader without
 * a card), which is how the vault drive will appear only while unlocked.
 * SCSI commands are executed in the main loop (usb_msc_poll), so the block
 * device may do slow work such as decryption. */
#ifndef USB_MSC_H
#define USB_MSC_H

#include <stdbool.h>
#include <stdint.h>

#include "usb_core.h"

#define MSC_BLOCK_SIZE 512u

typedef struct {
  uint32_t block_count;
  bool (*read)(uint32_t lba, uint8_t *buf);          /* one 512-byte block */
  bool (*write)(uint32_t lba, const uint8_t *buf);   /* NULL = read-only device */
} msc_disk_t;

typedef struct {
  uint32_t commands;
  uint32_t blocks_read;
  uint32_t blocks_written;
  uint32_t errors;
  uint8_t last_opcode;
} msc_stats_t;

extern const usb_class_t usb_msc_class;

/* Attach a medium (NULL = no medium). */
void usb_msc_set_disk(const msc_disk_t *disk);
/* TEST UNIT READY answered "no medium" so far: the computer's poll has seen the medium go (vdrive re-insert). */
uint32_t usb_msc_no_medium_answers(void);
/* Medium present (inserted) or removed. Insertion raises UNIT ATTENTION. */
void usb_msc_set_present(bool present);
bool usb_msc_present(void);
/* Write protection as reported to the host (default: protected). */
void usb_msc_set_write_protect(bool wp);
bool usb_msc_write_protected(void);
void usb_msc_get_stats(msc_stats_t *st);
/* Call from the main loop. */
void usb_msc_poll(void);

#endif /* USB_MSC_H */
