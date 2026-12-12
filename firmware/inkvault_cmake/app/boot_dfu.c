/* See boot_dfu.h. Reads option bytes, never writes them. */
#include "boot_dfu.h"
#include "console.h"
#include "fault.h"
#include "kconfirm.h"
#include "kernel.h"

#include "main.h"
#include "usb.h"

void boot_get_info(boot_info_t *info)
{
  uint32_t opt = FLASH->OPTSR_CUR;
  info->boot_sel_pin = (opt & FLASH_OPTSR_CUR_BOOT_SEL_Msk) != 0u;
  info->boot0_bit = (opt & FLASH_OPTSR_CUR_BOOT0_Msk) != 0u;
  info->rdp_level = (uint8_t)((opt & FLASH_OPTSR_CUR_RDP_LEVEL_Msk) >> FLASH_OPTSR_CUR_RDP_LEVEL_Pos);
  info->empty = (FLASH->ACR & FLASH_ACR_EMPTY_Msk) != 0u;
}

bool boot_dfu_possible(void)
{
  boot_info_t b;
  boot_get_info(&b);
  return !b.boot_sel_pin && !b.boot0_bit;
}

void boot_clear_empty(void)
{
  if (FLASH->ACR & FLASH_ACR_EMPTY_Msk) {
    /* EMPTY = 1 while the application runs means we were started by the ROM
     * bootloader's "go" command after a USB DFU update. The bootloader does not
     * reset the peripherals it used (AN2606), and in that state the RNG stopped
     * delivering data and the SPI1 LPDMA transfers failed (st-errata IV-ERR-012).
     * Clear EMPTY and restart cleanly from flash. */
    FLASH->ACR &= ~FLASH_ACR_EMPTY_Msk;   /* runtime bit, not an option byte */
    __DSB();
    NVIC_SystemReset();
  }
}

void boot_enter_dfu(void)
{
#if INKVAULT_DFU_ENTRY
  if (!boot_dfu_possible()) {
    return;
  }
  /* from the application: only after the owner held B4 (kconfirm.h) */
  if (kernel_serving((const void *)boot_enter_dfu) && !kconfirm_take(KC_OP_DFU, 0u)) {
    return;
  }
  console_flush();
  /* The host sees an unplug before the bootloader appears. Register level: the
   * kernel does not run the application's USB stack (kernel.h). */
  NVIC_DisableIRQ(USB_DRD_FS_IRQn);
  USB_DRD_FS->BCDR &= ~USB_BCDR_DPPU;
  HAL_Delay(100);
  __disable_irq();
  FLASH->ACR |= FLASH_ACR_EMPTY_Msk;
  __DSB();
  /* Nothing of the vault may wait in RAM for the bootloader (which can read memory): erase SRAM1 and SRAM2 in
   * hardware, as the fault trap does, then reset. EMPTY is a flash register, so it survives. */
  RCC->AHB1ENR |= RCC_AHB1ENR_RAMCFGEN;
  (void)RCC->AHB1ENR;
  fault_wipe_reset();
#endif
}
