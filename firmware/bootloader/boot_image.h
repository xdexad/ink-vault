/* InkVault signed firmware image: flash layout and manifest format.
 *
 * Flash bank 1 (512 KB):
 *   0x08000000  bootloader (24 KB): checks the application's signature at every start, receives updates
 *   0x08006000  version floor page (8 KB): lowest version a release bootloader still takes (boot_floor.c)
 *   0x08008000  manifest page (8 KB): the manifest of the installed application (2048 bytes used)
 *   0x0800A000  application slot (472 KB)
 * Flash bank 2 (512 KB, 0x08080000): the vault (app/storage/nvm.h); the bootloader never touches it.
 *
 * An update file (.ivfw) is the manifest followed by the application image. The manifest is signed
 * (ECDSA P-256 over SHA-256 of its first IV_MAN_SIGNED bytes) and holds the SHA-256 of the whole image
 * and of every 8 KB page of it. The bootloader checks the signature before it erases anything, then
 * checks each page against its hash before writing it; the manifest is written last, so an update that
 * stops halfway leaves no valid image and the device stays in update mode until a good one arrives.
 * All numbers little endian. Tools: firmware/tools/fw_sign.py; format: firmware/UPDATE_FORMAT.md. */
#ifndef BOOT_IMAGE_H
#define BOOT_IMAGE_H

#include <stdint.h>

#define IV_BOOT_BASE        0x08000000u
#define IV_BOOT_SIZE        0x8000u          /* 32 KB: 24 KB of code + the version floor page */
#ifndef IV_FLOOR_ADDR                         /* (a host test maps it elsewhere) */
#define IV_FLOOR_ADDR       0x08006000u      /* last bootloader page: release version floor (anti-rollback) */
#endif
#define IV_FLOOR_MAGIC      0x31524C46u      /* "FLR1" */
#define IV_MAN_ADDR         0x08008000u      /* manifest page */
#define IV_APP_ADDR         0x0800A000u
#define IV_APP_END          0x08080000u      /* end of bank 1 */
#define IV_APP_MAX          (IV_APP_END - IV_APP_ADDR)
#define IV_PAGE_SIZE        8192u
#define IV_APP_PAGES_MAX    (IV_APP_MAX / IV_PAGE_SIZE)   /* 59 */

#define IV_MAN_MAGIC        0x57465649u      /* "IVFW" */
#define IV_MAN_FORMAT       1u
#define IV_MAN_SIZE         2048u
#define IV_MAN_SIGNED       1984u            /* bytes covered by the signature */

#define IV_FLAG_DEV         0x00000001u      /* development build (test console): refused by a release bootloader */

/* Bootloader info block, at IV_BOOT_BASE + IV_BOOT_INFO_OFS (right after the vector table). */
#define IV_BOOT_INFO_OFS    0x200u
#define IV_BOOT_INFO_MAGIC  0x544F4256u      /* "VBOT" */

/* TAMP backup register BKP0R: set by the application before a reset to ask for update mode. */
#define IV_BKP_UPDATE       0x55504454u      /* "TDPU" */
/* TAMP BKP1R: written by the bootloader before it starts the application:
 * IV_BKP_BOOTED_MAGIC | (key index << 8) | bootloader version. */
#define IV_BKP_BOOTED_MAGIC 0xB0070000u

typedef struct {
  uint32_t magic;              /* IV_MAN_MAGIC */
  uint16_t format;             /* IV_MAN_FORMAT */
  uint16_t size;               /* IV_MAN_SIZE */
  uint32_t version;            /* major << 24 | minor << 16 | patch << 8 */
  uint32_t load_addr;          /* IV_APP_ADDR */
  uint32_t image_size;         /* bytes of the image after the manifest */
  uint32_t page_size;          /* IV_PAGE_SIZE */
  uint32_t flags;              /* IV_FLAG_* */
  uint32_t build_time;         /* Unix time of the signing */
  char version_str[16];        /* "1.3.0", NUL padded */
  uint8_t key_id[8];           /* first 8 bytes of SHA-256 of the public key (65 bytes, 04 || X || Y) */
  char git[8];                 /* commit, NUL padded */
  uint8_t image_sha256[32];
  uint8_t page_sha256[IV_APP_PAGES_MAX][32];
  uint8_t sig_r[32];           /* ECDSA P-256, big endian */
  uint8_t sig_s[32];
} iv_manifest_t;

typedef struct {
  uint32_t magic;              /* IV_BOOT_INFO_MAGIC */
  uint32_t version;            /* bootloader version */
  uint32_t flags;              /* bit 0: development bootloader (accepts IV_FLAG_DEV images) */
  uint32_t key_count;
  uint8_t key_id[4][8];
  char name[16];               /* "dev" / "release" */
} iv_boot_info_t;

_Static_assert(sizeof(iv_manifest_t) == IV_MAN_SIZE, "manifest size");
_Static_assert(__builtin_offsetof(iv_manifest_t, sig_r) == IV_MAN_SIGNED, "signed part");

#endif /* BOOT_IMAGE_H */
