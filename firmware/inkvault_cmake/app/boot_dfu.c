/* See boot_dfu.h. Reads option bytes, never writes them. */
#include "boot_dfu.h"

#include <string.h>

#include "../../bootloader/boot_image.h"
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

bool boot_rom_possible(void)
{
  boot_info_t b;
  boot_get_info(&b);
  return !b.boot_sel_pin && !b.boot0_bit;
}

static const iv_boot_info_t *loader(void)
{
  const iv_boot_info_t *bi = (const iv_boot_info_t *)(IV_BOOT_BASE + IV_BOOT_INFO_OFS);
  return bi->magic == IV_BOOT_INFO_MAGIC ? bi : NULL;
}

bool boot_dfu_possible(void)
{
  return loader() != NULL;
}

void boot_signed_info(boot_signed_t *info)
{
  memset(info, 0, sizeof(*info));
  info->key = -1;
  const iv_boot_info_t *bi = loader();
  if (bi == NULL) return;
  info->present = true;
  info->release = (bi->flags & 1u) == 0u;
  info->version = (uint8_t)bi->version;
  uint32_t booted = TAMP->BKP1R;
  if ((booted & 0xFFFF0000u) == IV_BKP_BOOTED_MAGIC) {
    info->checked = true;
    info->key = (int8_t)((booted >> 8) & 0xFFu);
  }
  const iv_manifest_t *m = (const iv_manifest_t *)IV_MAN_ADDR;
  if (m->magic == IV_MAN_MAGIC) {
    memcpy(info->fw_version, m->version_str, sizeof(m->version_str));
    info->fw_version[sizeof(info->fw_version) - 1u] = '\0';
    memcpy(info->git, m->git, sizeof(m->git));
    info->git[8] = '\0';
    memcpy(info->key_id, m->key_id, sizeof(info->key_id));
    info->dev_image = (m->flags & IV_FLAG_DEV) != 0u;
    info->image_size = m->image_size;
  }
}

/* USB unplug for the host, then RAM erased in hardware and reset (fault_wipe_reset). */
static void leave(void)
{
  console_flush();
  /* The host sees an unplug before the bootloader appears. Register level: the
   * kernel does not run the application's USB stack (kernel.h). */
  NVIC_DisableIRQ(USB_DRD_FS_IRQn);
  USB_DRD_FS->BCDR &= ~USB_BCDR_DPPU;
  HAL_Delay(100);
  __disable_irq();
  /* Nothing of the vault may wait in RAM for the bootloader: erase SRAM1 and SRAM2 in
   * hardware, as the fault trap does, then reset. */
  RCC->AHB1ENR |= RCC_AHB1ENR_RAMCFGEN;
  (void)RCC->AHB1ENR;
  fault_wipe_reset();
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
  HAL_PWR_DisableRTCDomainWriteProtection();
  TAMP->BKP0R = IV_BKP_UPDATE;               /* the bootloader reads and clears it */
  leave();
#endif
}

void boot_enter_rom(void)
{
#if INKVAULT_DFU_ENTRY && INKVAULT_DEV_COMMANDS
  if (!boot_rom_possible()) {
    return;
  }
  if (kernel_serving((const void *)boot_enter_rom) && !kconfirm_take(KC_OP_DFU, 0u)) {
    return;
  }
  FLASH->ACR |= FLASH_ACR_EMPTY_Msk;         /* EMPTY is a flash register: it survives the reset */
  __DSB();
  leave();
#endif
}
