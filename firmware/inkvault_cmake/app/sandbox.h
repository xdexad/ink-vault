/* Unprivileged sandbox for code that parses data from the computer.
 *
 * sandbox_call() runs one function in unprivileged Thread mode on its own
 * stack inside a 4 KB arena (the first 4 KB of application RAM). While it runs,
 * the MPU lets it read and execute the firmware image and read/write only that
 * arena: no other RAM (neither the kernel's nor the rest of the application's),
 * no vault flash, no peripherals (mpu.h). A bug in the sandboxed parser can
 * therefore only corrupt its own arena; any other access is a MemManage fault,
 * which ends in the fault trap (all SRAM wiped, reset). The general-purpose
 * and floating-point registers are cleared before the parser starts.
 *
 * sandbox_call() is a kernel call (kapi.h): the application calls it through
 * the SVC gate. The only way back is one SVC at a fixed address after the call
 * (sandbox_svc_return); any other SVC from the sandbox, including a kernel
 * call, is a fault (kernel.c). */
#ifndef SANDBOX_H
#define SANDBOX_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define SANDBOX_SIZE       4096u                 /* arena, MPU region (32-byte aligned) */
#define SANDBOX_STACK      1024u                 /* top of the arena */
#define SANDBOX_DATA_SIZE  (SANDBOX_SIZE - SANDBOX_STACK)
#define SANDBOX_SVC_RETURN 0x5Bu                 /* SVC immediate of the way back */

typedef uint32_t (*sandbox_fn_t)(void *arg);

/* Data area of the arena (SANDBOX_DATA_SIZE bytes) for the function's input and output. */
void *sandbox_data(void);
/* Address range of the arena (for the MPU). */
uintptr_t sandbox_base(void);
/* Run fn(arg) unprivileged; arg must point into sandbox_data(). Returns fn's result. */
uint32_t sandbox_call(sandbox_fn_t fn, void *arg);
/* Calls made so far (console). */
uint32_t sandbox_calls(void);
/* A sandboxed function is running (kernel.c: only its return SVC is allowed). */
bool sandbox_active(void);
/* The address after the return SVC (kernel.c checks the stacked PC). */
void sandbox_svc_return(void);

#endif
