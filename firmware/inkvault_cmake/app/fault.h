/* Fault handling: every CPU fault, an unexpected NMI and any interrupt
 * without a handler end in one trap that
 *   1. switches to a private stack (the main stack may be the culprit),
 *   2. stores a short record (vector, PC, LR, xPSR, fault status and
 *      address registers) in TAMP backup registers 24..31, which keep
 *      their value over a reset,
 *   3. erases all SRAM (SRAM1 and SRAM2) with the RAMCFG hardware erase,
 *      so no key, PIN or decrypted entry survives the fault,
 *   4. resets the chip.
 * At the next start fault_init() moves the record into RAM, clears the
 * backup registers and the console shows it ('fault', 'info').
 * The record holds addresses and status bits only, never data or CPU
 * registers r0-r12 (they may hold secrets).
 *
 * Also here: the stack high-water mark (the stack is painted at start). */
#ifndef FAULT_H
#define FAULT_H

#include <stdbool.h>
#include <stdint.h>

typedef struct {
  uint8_t  vector;     /* IPSR at the trap: 2 NMI, 3 HardFault, 4 MemManage, 5 BusFault,
                          6 UsageFault, 16+n IRQ n without a handler */
  bool     framed;     /* pc/lr/xpsr come from a valid exception frame */
  uint32_t pc, lr, xpsr;
  uint32_t cfsr, hfsr;
  uint32_t addr;       /* MMFAR or BFAR when valid, else 0 */
  uint32_t sp;         /* stack pointer at the fault */
} fault_record_t;

/* Call once at start, after the RTC domain is writable (rtc_clock_init).
 * Enables the separate MemManage/BusFault/UsageFault exceptions and
 * collects a record left by a fault before the last reset.
 * Returns true if there was one. */
bool fault_init(void);
/* Erase SRAM1 and SRAM2 in hardware (RAMCFG) and reset; registers only.
 * The RAMCFG clock must be on. Also the tamper response. */
void fault_wipe_reset(void) __attribute__((naked, noreturn));
/* Record of the fault that caused the last reset, if any. */
const fault_record_t *fault_last(void);
void fault_forget(void);
/* Short name of a record's vector, e.g. "BusFault". */
const char *fault_vector_name(uint8_t vector);
/* One-line description of the record (for the console). */
void fault_print(const fault_record_t *r);

/* The trap itself (also called by the NMI handler for an unexpected NMI). */
void fault_trap(void) __attribute__((noreturn));

/* Stack: paint the unused part at start, measure the deepest use. */
void fault_stack_paint(void);
uint32_t fault_stack_used(void);
uint32_t fault_stack_size(void);

/* Console: fault [clear|test read|undef|stack|irq] (tests in development builds). */
void fault_cmd(int argc, char **argv);

#endif /* FAULT_H */
