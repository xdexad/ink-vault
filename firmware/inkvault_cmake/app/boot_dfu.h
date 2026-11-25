/* Firmware update over USB with the ST ROM bootloader (USB DFU).
 *
 * Entry without option bytes and without jumping into system memory:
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
/* True if the EMPTY method reaches the bootloader with these option bytes. */
bool boot_dfu_possible(void);
/* Call first at start-up: if started by the bootloader's "go" (EMPTY = 1),
 * clears EMPTY and performs a clean system reset (does not return then). */
void boot_clear_empty(void);
/* Disconnect USB, set EMPTY and reset into the ROM DFU bootloader.
 * Returns only if not possible or not compiled in. */
void boot_enter_dfu(void);

#endif /* BOOT_DFU_H */
