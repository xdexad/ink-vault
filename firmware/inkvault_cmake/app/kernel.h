/* Privilege split: a small privileged kernel and the unprivileged application.
 *
 * Kernel (privileged, data in the kernel parts of SRAM1 / SRAM2, mpu.h): the
 * vault (PIN, key, record log, entries, audit), flash programming, the crypto
 * engines (SAES / AES / HASH / PKA / RNG), backup, TOTP secrets, the link
 * session and pairing keys, the smart-card key store and PIV applet, the clock,
 * tamper and fault handling, power and supply monitoring, the MPU, the
 * sandbox, the display's DMA channel and every interrupt handler.
 *
 * Application (unprivileged Thread mode on its own stack, PSP): the main loop
 * with buttons, the console and its commands, the UI, the display, the LEDs,
 * the USB device stack (its interrupt is only acknowledged by the kernel and
 * handled in the loop, usb.h) and the link protocol. It reaches the kernel
 * only through the kernel calls of kapi.h: one SVC per call, the kernel checks
 * every pointer (the whole range must be accessible to unprivileged code, so
 * the kernel never reads or writes its own memory on the application's
 * behalf) and the entry ids (no device record, no smart-card key), then runs
 * the function in privileged Thread mode on the kernel stack (MSP) and returns
 * the result. Any failed check is a fault: the fault trap wipes SRAM and resets.
 *
 * The kernel never follows a code pointer from application RAM and runs
 * application code only where it is plain computation (wordlist, DER, CRC) or
 * console output into the UART ring (console.h).
 *
 * Not protected by the split: what the application handles by design. While the
 * vault is unlocked it reads entries (it shows, types and sends them), and the
 * approval screens are application code. The approvals themselves are not: the
 * kernel watches B4 itself and lets a change through only after a hold
 * (kconfirm.h). */
#ifndef KERNEL_H
#define KERNEL_H

#include <stdbool.h>
#include <stdint.h>

#include "console.h"

/* Before the switch (privileged): register the console command table (flash). */
void kernel_init(void);
/* Drop to unprivileged Thread mode on the application stack and run loop(); never returns. */
void kernel_start_app(void (*loop)(void)) __attribute__((noreturn));
/* The application runs unprivileged now. */
bool kernel_app_started(void);
/* Kernel calls made so far (console). */
uint32_t kernel_calls(void);
/* The most frequent kernel calls as (number, count) pairs into out (bytes / 8 pairs), highest
 * first; reset clears the counts afterwards. Returns the number of pairs. */
uint32_t kernel_call_top(uint32_t *out, uint32_t bytes, bool reset);

/* Kernel calls for the application (kapi.h). */
void kernel_usb_irq(bool on);          /* enable / disable the USB interrupt */
void kernel_reset(void) __attribute__((noreturn));
bool kernel_icache(int on);            /* 1 start, 0 stop the instruction cache */
/* Stack high-water marks in bytes: kernel (MSP) and application (PSP). */
void kernel_stack_report(uint32_t *kernel_used, uint32_t *app_used);
uint32_t kernel_app_stack_size(void);

/* The kernel is running fn as a kernel call of the application right now (not as
 * a direct call from other kernel code): lets a function serve the application
 * less than it serves the kernel. */
bool kernel_serving(const void *fn);

/* Pointer check used by the kernel calls (also for tests): [p, p + len) is
 * readable (write = false) or writable by unprivileged code. */
bool kernel_user_range(const void *p, uint32_t len, bool write);

#endif /* KERNEL_H */
