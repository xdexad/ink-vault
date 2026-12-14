/* Bootloader self-update (kernel): a new InkVault bootloader, signed like a firmware image, installed by the
 * running firmware after the owner's B4 hold. No option bytes are touched: this works only while the
 * bootloader pages are not write-protected (a final device with WRP on group 0 refuses it; docs/HARDENING.md).
 *
 * File (.ivbl, firmware/tools/fw_sign.py sign-boot): the 2048-byte manifest of boot_image.h with load address
 * 0x08000000, flag IV_FLAG_BOOT, the bootloader version (BOOT_VERSION) as version and an image of at most
 * 16 KB (flash pages 0 and 1, write-protection group 0), followed by the image.
 *
 *   1. bootupd_begin() erases the staging area: the last three pages of the application slot
 *      (0x0807A000..0x0807FFFF), which must lie after the installed firmware image.
 *   2. bootupd_write() programs the file there, in 16-byte multiples (the application cannot change flash, so
 *      what the kernel checks later is what it copies).
 *   3. bootupd_check() checks the staged file: format, a key the INSTALLED bootloader trusts (a release
 *      bootloader: the release key only, and never a development bootloader image), the signature, the image
 *      and page hashes, the new bootloader's own information block, and the version (a release bootloader
 *      only moves forward). The owner's confirmation binds to bootupd_arg().
 *   4. bootupd_install() (needs the kernel-seen hold, KC_OP_BOOTUPD) checks again and copies the image to
 *      pages 0 and 1: about 0.2 s in which a power cut leaves no bootloader (recovery: the ST-LINK or ST's ROM
 *      bootloader; the vault in bank 2 is never touched). Refused while the supply monitor reports low
 *      voltage. The new bootloader runs from the next reset. */
#ifndef BOOTUPD_H
#define BOOTUPD_H

#include <stdbool.h>
#include <stdint.h>

#define BOOTUPD_STAGE      0x0807A000u           /* last three 8 KB pages of bank 1 */
#define BOOTUPD_STAGE_SIZE 0x6000u
#define BOOTUPD_IMAGE_MAX  0x4000u               /* pages 0 and 1 */

typedef enum {
  BU_OK = 0,
  BU_ERR_STATE,         /* not begun, or nothing staged */
  BU_ERR_RANGE,         /* write outside the staging area or not 16-byte aligned */
  BU_ERR_FLASH,         /* erase / program / verify failed */
  BU_ERR_SLOT,          /* the installed firmware reaches into the staging area */
  BU_ERR_FORMAT,        /* not a bootloader file for this layout */
  BU_ERR_KEY,           /* signed with a key the installed bootloader does not trust */
  BU_ERR_SIGNATURE,
  BU_ERR_HASH,          /* image or page hash differs */
  BU_ERR_IMAGE,         /* the image is not an InkVault bootloader (vectors, information block) */
  BU_ERR_VERSION,       /* a release bootloader takes only a newer version */
  BU_ERR_DEV,           /* a development bootloader image for a release bootloader */
  BU_ERR_DENIED,        /* no owner hold */
  BU_ERR_POWER,         /* supply low */
  BU_ERR_PROTECTED,     /* the bootloader pages are write-protected */
} bootupd_status_t;

typedef struct {
  uint32_t version;     /* new bootloader version */
  uint32_t current;     /* installed bootloader version */
  uint32_t size;        /* image bytes */
  uint8_t key_index;    /* 0 release, 1 development */
  bool dev_boot;        /* the new bootloader is a development bootloader */
  uint8_t sha8[8];      /* first bytes of the image SHA-256 */
} bootupd_info_t;

/* Erase the staging area. */
bootupd_status_t bootupd_begin(void);
/* Program len bytes (multiple of 16) at offset off of the file (0 = manifest). */
bootupd_status_t bootupd_write(uint32_t off, const uint8_t *data, uint32_t len);
/* Check the staged file; out may be NULL. */
bootupd_status_t bootupd_check(bootupd_info_t *out);
/* The value the owner's confirmation binds to (0 if nothing good is staged). */
uint32_t bootupd_arg(void);
/* Install the checked file (owner's hold, kconfirm.h KC_OP_BOOTUPD with bootupd_arg()). */
bootupd_status_t bootupd_install(void);
/* Short name of a status. */
const char *bootupd_status_name(bootupd_status_t s);

#endif
