/* Bootloader vector table and reset handler (only the core exceptions: the bootloader runs without
 * interrupts). A fault lights the red LED and stops; the ST-LINK or a power cycle gets out of it. A double ECC
 * error in the manifest or floor page is repaired by the NMI handler (boot.h, boot_ecc_page). */
#include "boot.h"

#include "stm32_hal.h"

extern uint32_t _sidata, _sdata, _edata, _sbss, _ebss, _estack;
int main(void);

void Reset_Handler(void);
void Fault_Handler(void);
void NMI_Handler(void);

volatile uint32_t boot_ecc_page;

__attribute__((noreturn)) void Reset_Handler(void)
{
  SCB->CPACR |= (3u << 20) | (3u << 22);                /* FPU: the HAL is built for hard float */
  __DSB();
  __ISB();
  uint32_t *s = &_sidata, *d = &_sdata;
  while (d < &_edata) *d++ = *s++;
  for (d = &_sbss; d < &_ebss; d++) *d = 0u;
  (void)main();
  for (;;) { }
}

__attribute__((noreturn)) void Fault_Handler(void)
{
  boot_led(1, 0);
  for (;;) { }
}

/* Double ECC error (RM0522 6.8.5) while reading a page that may be erased: erase it and restart. Anything else
 * is a fault. */
__attribute__((noreturn)) void NMI_Handler(void)
{
  uint32_t page = boot_ecc_page;
  if ((FLASH->ECCDETR & FLASH_ECCDETR_ECCD) != 0u && (page == IV_MAN_ADDR || page == IV_FLOOR_ADDR)) {
    FLASH->ECCDETR = FLASH_ECCDETR_ECCD;                /* write 1 to clear */
    boot_ecc_page = 0u;
    (void)bf_erase(page);
    boot_reset();
  }
  Fault_Handler();
}

__attribute__((section(".vectors"), used)) const void *const __VECTOR_TABLE[16] = {
  &_estack, (const void *)Reset_Handler, (const void *)NMI_Handler, (const void *)Fault_Handler,
  (const void *)Fault_Handler, (const void *)Fault_Handler, (const void *)Fault_Handler, (const void *)Fault_Handler,
  0, 0, 0, (const void *)Fault_Handler, (const void *)Fault_Handler, 0, (const void *)Fault_Handler,
  (const void *)Fault_Handler,
};
