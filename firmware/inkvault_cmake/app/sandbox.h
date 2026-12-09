/* Unprivileged sandbox for code that parses data from the computer.
 *
 * sandbox_call() runs one function in unprivileged Thread mode on its own
 * stack inside a 4 KB arena. The MPU lets unprivileged code read and execute
 * the firmware image and read/write only that arena: no other RAM (vault key,
 * decrypted entries, the rest of the firmware's state), no vault flash, no
 * peripherals. A bug in the sandboxed parser can therefore only corrupt its
 * own arena; any other access is a MemManage fault, which ends in the fault
 * trap (all SRAM wiped, reset).
 *
 * The way back to privileged mode is one SVC at a fixed address in
 * sandbox_call(); an SVC from anywhere else is treated as a fault. */
#ifndef SANDBOX_H
#define SANDBOX_H

#include <stddef.h>
#include <stdint.h>

#define SANDBOX_SIZE       4096u                 /* arena, MPU region (32-byte aligned) */
#define SANDBOX_STACK      1024u                 /* top of the arena */
#define SANDBOX_DATA_SIZE  (SANDBOX_SIZE - SANDBOX_STACK)

typedef uint32_t (*sandbox_fn_t)(void *arg);

/* Data area of the arena (SANDBOX_DATA_SIZE bytes) for the function's input and output. */
void *sandbox_data(void);
/* Address range of the arena (for the MPU). */
uintptr_t sandbox_base(void);
/* Run fn(arg) unprivileged; arg should point into sandbox_data(). Returns fn's result. */
uint32_t sandbox_call(sandbox_fn_t fn, void *arg);
/* Calls made so far (console). */
uint32_t sandbox_calls(void);

#endif
