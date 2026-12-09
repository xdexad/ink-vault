/* Memory protection unit (runtime only: the MPU resets with the chip, nothing
 * is written to option bytes). Code and SRAM keep the memory attributes of the
 * default map (caching and timing do not change); the vault flash and the OTP /
 * device-information area are non-cacheable (a cacheable read of 0x08FFF800 is
 * a BusFault):
 *   0  application flash   0x08000000..0x0807FFFF  read-only, executable
 *   1  vault flash (nvm)   0x08080000..0x080FFFFF  read/write, never executed
 *   2  OTP + device info   0x08FFE000..0x08FFFFFF  read-only, never executed:
 *      a stray CPU write can never program the one-time area
 *   3  SRAM below the sandbox arena               read/write privileged, never executed
 *   4  null page           0x00000000..0x00000FFF  read-only, never executed:
 *      writes through and calls of a NULL pointer fault
 *   5  sandbox arena (4 KB, sandbox.h)            read/write for unprivileged code, never executed
 *   6  SRAM above the arena ..0x2003FFFF (incl. SRAM2 with the vault key)
 *                                                  read/write privileged, never executed
 * Flash (0) and OTP (2) are readable by unprivileged code; anything else keeps the
 * default map for privileged code only, so the sandbox reaches no peripheral. A violation is a MemManage
 * fault: the fault trap wipes SRAM and resets (fault.h). */
#ifndef MPU_H
#define MPU_H

#include <stdbool.h>
#include <stdint.h>

#define MPU_REGIONS_USED 7u

void mpu_init(void);
bool mpu_enabled(void);
/* Address inside the null-page region, for the console test (a write there must fault). */
uintptr_t mpu_null_addr(void);
/* Region n as text ("0 08000000-0807FFFF RO X"); false past the last one. */
bool mpu_region_str(uint32_t n, char *out, uint32_t max);

#endif /* MPU_H */
