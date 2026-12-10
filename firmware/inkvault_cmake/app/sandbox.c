/* See sandbox.h. */
#include "sandbox.h"

#include "main.h"
#include "mpu.h"

/* First in application RAM (linker script: .sandbox_arena), so the MPU can
 * shrink the application region to just the arena. */
static uint8_t arena[SANDBOX_SIZE] __attribute__((section(".sandbox_arena"), aligned(32)));
static uint32_t calls;
static volatile bool active;

/* Low level: clear the registers, switch to unprivileged + PSP, call fn(arg),
 * come back through SVC 0x5B (kernel.c). */
uint32_t sandbox_enter(sandbox_fn_t fn, void *arg) __attribute__((naked));
uint32_t sandbox_enter(sandbox_fn_t fn, void *arg)
{
  __asm volatile(
    "push  {r4-r11, lr}            \n"
    "sub   sp, sp, #4              \n"   /* 8-byte alignment */
    "vpush {d8-d15}                \n"   /* callee-saved FP registers of the caller */
    "mov   r12, r0                 \n"
    "mov   r0, r1                  \n"
    "mov   r1, #0                  \n"
    "vmov  s0, r1                  \n"   /* no kernel value reaches the parser in a register */
    "vmov  s1, r1                  \n"
    "vmov  d1, r1, r1              \n"
    "vmov  d2, r1, r1              \n"
    "vmov  d3, r1, r1              \n"
    "vmov  d4, r1, r1              \n"
    "vmov  d5, r1, r1              \n"
    "vmov  d6, r1, r1              \n"
    "vmov  d7, r1, r1              \n"
    "vmov  d8, r1, r1              \n"
    "vmov  d9, r1, r1              \n"
    "vmov  d10, r1, r1             \n"
    "vmov  d11, r1, r1             \n"
    "vmov  d12, r1, r1             \n"
    "vmov  d13, r1, r1             \n"
    "vmov  d14, r1, r1             \n"
    "vmov  d15, r1, r1             \n"
    "mov   r2, #0                  \n"
    "mov   r3, #0                  \n"
    "mov   r4, #0                  \n"
    "mov   r5, #0                  \n"
    "mov   r6, #0                  \n"
    "mov   r7, #0                  \n"
    "mov   r8, #0                  \n"
    "mov   r9, #0                  \n"
    "mov   r10, #0                 \n"
    "mov   r11, #0                 \n"
    "mrs   r1, control             \n"
    "orr   r1, r1, #3              \n"   /* nPRIV = 1, SPSEL = 1 (PSP) */
    "msr   control, r1             \n"
    "isb                           \n"
    "mov   r1, #0                  \n"
    "blx   r12                     \n"   /* unprivileged from here ... */
    "svc   #0x5B                   \n"   /* ... until here */
    ".global sandbox_svc_return    \n"
    ".thumb_func                   \n"
    "sandbox_svc_return:           \n"
    "mrs   r1, control             \n"   /* privileged again (kernel.c cleared nPRIV) */
    "bic   r1, r1, #2              \n"   /* back to MSP */
    "msr   control, r1             \n"
    "isb                           \n"
    "vpop  {d8-d15}                \n"
    "add   sp, sp, #4              \n"
    "pop   {r4-r11, pc}            \n");
}

void *sandbox_data(void)
{
  return arena;
}

uintptr_t sandbox_base(void)
{
  return (uintptr_t)arena;
}

uint32_t sandbox_calls(void)
{
  return calls;
}

bool sandbox_active(void)
{
  return active;
}

uint32_t sandbox_call(sandbox_fn_t fn, void *arg)
{
  calls++;
  /* The application's stack pointer and limit (PSP) are borrowed and given back. */
  uint32_t psp = __get_PSP(), psplim = __get_PSPLIM();
  __set_PSPLIM(0u);
  __set_PSP((uint32_t)(uintptr_t)&arena[SANDBOX_SIZE]);
  __set_PSPLIM((uint32_t)(uintptr_t)&arena[SANDBOX_DATA_SIZE]);
  mpu_sandbox_enter((uintptr_t)arena, SANDBOX_SIZE);
  active = true;
  __DSB();
  uint32_t r = sandbox_enter(fn, arg);
  active = false;
  mpu_sandbox_exit();
  __set_PSPLIM(0u);
  __set_PSP(psp);
  __set_PSPLIM(psplim);
  return r;
}
