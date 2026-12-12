/* Firmware update over USB.
 *
 * Normal path: the InkVault bootloader (firmware/bootloader/) at the start of flash checks the
 * application's signature at every start and has an update mode that takes signed images only
 * (firmware/UPDATE_FORMAT.md). boot_enter_dfu() asks for it through TAMP backup register 0 and resets
 * (RAM erased first). The bootloader shows up as the USB serial port "InkVault update".
 *
 * Development builds can still reach the ST ROM bootloader (boot_enter_rom(), console `dfu rom`), which
 * writes any image: entry without option bytes and without jumping into system memory:
 * with BOOT_SEL = 0 and BOOT0 option bit = 0, the chip boots the ROM
 * bootloader when FLASH_ACR.EMPTY = 1 (AN2606 Pattern 19). EMPTY is a
 * runtime bit, set and cleared by software and kept across a system reset,
 * so the firmware sets it and resets; the bootloader enumerates as
 * 0483:df11 and STM32CubeProgrammer writes the new image (port=usb1). After
 * "go" (or a power cycle, which reloads EMPTY from the flash contents) the
 * application runs and clears EMPTY at start-up.
 *
 * Compiled in when INKVAULT_DFU_ENTRY = 1 (CMakeLists.txt, default for
 * development). Security: on a released device the ROM DFU path must need
 * a physical confirmation, and RDP must be set by the owner. */
#ifndef BOOT_DFU_H
#define BOOT_DFU_H

#include <stdbool.h>
#include <stdint.h>

#ifndef INKVAULT_DFU_ENTRY
#define INKVAULT_DFU_ENTRY 0
#endif

typedef struct {
  bool boot_sel_pin;   /* BOOT_SEL option: 1 = BOOT0 from the pin */
  bool boot0_bit;      /* BOOT0 option bit */
  uint8_t rdp_level;   /* RDP level code from FLASH_OPTSR_CUR (read only) */
  bool empty;          /* FLASH_ACR.EMPTY */
} boot_info_t;

void boot_get_info(boot_info_t *info);
/* True if the InkVault bootloader is installed (update mode reachable). */
bool boot_dfu_possible(void);
/* True if the EMPTY method reaches the ST ROM bootloader with these option bytes. */
bool boot_rom_possible(void);
/* Call first at start-up: if started by the bootloader's "go" (EMPTY = 1),
 * clears EMPTY and performs a clean system reset (does not return then). */
void boot_clear_empty(void);
/* Disconnect USB, erase RAM and reset into the bootloader's update mode (signed images only). From the
 * application only after the owner's hold (kconfirm KC_OP_DFU). Returns only if not possible. */
void boot_enter_dfu(void);
/* Development builds: the same into the ST ROM DFU bootloader (any image). Returns if refused. */
void boot_enter_rom(void);

typedef struct {
  bool present;          /* InkVault bootloader installed */
  bool release;          /* release bootloader (only the release key, no development images) */
  uint8_t version;       /* bootloader version */
  bool checked;          /* this start: the bootloader checked the signature (TAMP BKP1R) */
  int8_t key;            /* key that signed this application: 0 release, 1 development, -1 unknown */
  bool dev_image;        /* the manifest marks a development build */
  char fw_version[16];   /* from the manifest */
  char git[9];
  uint8_t key_id[8];
  uint32_t image_size;
} boot_signed_t;

void boot_signed_info(boot_signed_t *info);

#endif /* BOOT_DFU_H */
