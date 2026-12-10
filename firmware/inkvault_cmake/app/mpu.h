/* Memory protection unit (runtime only: the MPU resets with the chip, nothing
 * is written to option bytes). It separates the privileged kernel (vault,
 * crypto, flash, device keys: app/kernel.h) from the unprivileged application
 * (main loop: buttons, console, UI, display, USB, link). Code and SRAM keep the
 * memory attributes of the default map; the vault flash and the OTP / device-
 * information area are non-cacheable (a cacheable read of 0x08FFF800 is a
 * BusFault). The eight regions of the Cortex-M33:
 *   0  application flash   0x08000000..0x0807FFFF  read-only for both, executable
 *   1  vault flash (nvm)   0x08080000..0x080FFFFF  read/write privileged, never executed
 *   2  OTP + device info   0x08FFE000..0x08FFFFFF  read-only for both, never executed:
 *      a stray CPU write can never program the one-time area
 *   3  kernel RAM          SRAM1 head: kernel data, kernel stack
 *                                                  read/write privileged, never executed
 *   4  application RAM     SRAM1 tail + SRAM2 head: sandbox arena, data, heap, the
 *                          main loop's stack, buffers for secrets the UI / USB /
 *                          link handle (shown, typed, sent)
 *                                                  read/write for both, never executed
 *   5  kernel secrets      SRAM2 tail: vault key, decrypted records, link session
 *                          keys, smart-card key   read/write privileged, never executed
 *   6  APB1 + APB2 peripherals 0x40000000..0x4001FFFF (timers, USART2, SPI1, USB)
 *                                                  read/write for both, device memory
 *   7  GPIO A..H           0x42020000..0x42021FFF  read/write for both, device memory
 * Everything else (flash controller, RCC, PWR, TAMP / RTC, DMA, crypto engines,
 * the system control space) keeps the default map for privileged code only; an
 * unprivileged access is a MemManage or BusFault: the fault trap wipes SRAM and
 * resets (fault.h).
 *
 * While a sandboxed parser runs (sandbox.h), region 4 covers only the sandbox
 * arena and regions 6 and 7 are off: the parser reaches nothing but its arena,
 * the code and the OTP area. */
#ifndef MPU_H
#define MPU_H

#include <stdbool.h>
#include <stdint.h>

#define MPU_REGIONS_USED 8u

void mpu_init(void);
bool mpu_enabled(void);
/* Region 4 = the arena only, peripherals off (sandbox entry) / the normal map again. */
void mpu_sandbox_enter(uintptr_t base, uint32_t size);
void mpu_sandbox_exit(void);
/* Address ranges for the console and the pointer checks of the kernel calls. */
uintptr_t mpu_app_ram_start(void);
uintptr_t mpu_app_ram_end(void);       /* first byte after it */
/* An address in kernel RAM, for the console tests (an unprivileged read must fault). */
uintptr_t mpu_kernel_ram_addr(void);
/* Region n as text ("0 08000000-0807FFFF RO any X"); false past the last one. */
bool mpu_region_str(uint32_t n, char *out, uint32_t max);

#endif /* MPU_H */
