/* SECRET_RAM places a buffer in SRAM2 (section .sram2, see the linker script).
 * SRAM2 is a TAMP "device secret": a tamper detection erases it in hardware
 * and blocks access to it until the tamper flag is cleared. Only buffers that
 * hold secrets go there (vault key, RAM disk); the stack, the interrupt state
 * and everything else stay in SRAM1, so the firmware can still run its
 * tamper response while SRAM2 is blocked.
 *
 * The section is not zeroed by the start-up code (it must not touch SRAM2
 * before tamp_init() has cleared a pending tamper flag); tamp_init() zeroes
 * it. Host builds (tests, fuzzers) ignore the attribute. */
#ifndef SECRET_RAM_H
#define SECRET_RAM_H

#if defined(__ARM_EABI__)
#define SECRET_RAM __attribute__((section(".sram2"), aligned(8)))
#else
#define SECRET_RAM
#endif

#endif
