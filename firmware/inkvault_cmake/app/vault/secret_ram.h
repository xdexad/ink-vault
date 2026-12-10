/* SECRET_RAM places a kernel buffer in SRAM2 (section .sram2, see the linker
 * script); SECRET_RAM_APP places an application buffer there (.sram2_app):
 * secrets the unprivileged side handles by design (frames, requests, fill
 * values, the typing queue, the generator's password, backup words on the
 * screen, the RAM disk). The kernel part is privileged only (mpu.h).
 * SRAM2 is a TAMP "device secret": a tamper detection erases it in hardware
 * and blocks access to it until the tamper flag is cleared. Only state that
 * holds secrets goes there: the vault key, the RAM disk, decrypted entries and
 * records (entries, backup, AES-GCM work buffer), the backup key and words,
 * the encrypted-link session keys, received frames and decrypted requests, pending link
 * requests, fill values, the typing queue, the generator's password and the
 * smart-card state. The stack, the interrupt state and everything else stay in
 * SRAM1, so the firmware can still run its tamper response while SRAM2 is
 * blocked. Buffers placed here must be zero-initialised (no initialiser).
 *
 * The section is not zeroed by the start-up code (it must not touch SRAM2
 * before tamp_init() has cleared a pending tamper flag); tamp_init() zeroes
 * it. Host builds (tests, fuzzers) ignore the attribute. */
#ifndef SECRET_RAM_H
#define SECRET_RAM_H

#if defined(__ARM_EABI__)
#define SECRET_RAM __attribute__((section(".sram2"), aligned(8)))
#define SECRET_RAM_APP __attribute__((section(".sram2_app"), aligned(8)))
#else
#define SECRET_RAM
#define SECRET_RAM_APP
#endif

#endif
