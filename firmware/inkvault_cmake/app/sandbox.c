/* See sandbox.h. */
#include "sandbox.h"

#include "main.h"

static uint8_t arena[SANDBOX_SIZE] __attribute__((aligned(32)));
static uint32_t calls;

/* Low level: switch to unprivileged + PSP, call fn(arg), come back through SVC 0x5B. */
uint32_t sandbox_enter(sandbox_fn_t fn, void *arg) __attribute__((naked));
uint32_t sandbox_enter(sandbox_fn_t fn, void *arg)
{
  __asm volatile(
    "push  {r4, r5, r6, lr}        \n"
    "mov   r6, r0                  \n"
    "mov   r0, r1                  \n"
    "mrs   r4, control             \n"
    "orr   r5, r4, #3              \n"   /* nPRIV = 1, SPSEL = 1 (PSP) */
    "msr   control, r5             \n"
    "isb                           \n"
    "blx   r6                      \n"   /* unprivileged from here ... */
    "svc   #0x5B                   \n"   /* ... until here */
    ".global sandbox_svc_return    \n"
    "sandbox_svc_return:           \n"
    "mrs   r1, control             \n"   /* privileged again (SVC cleared nPRIV) */
    "bic   r1, r1, #2              \n"   /* back to MSP */
    "msr   control, r1             \n"
    "isb                           \n"
    "pop   {r4, r5, r6, pc}        \n");
}

extern void fault_trap(void);

/* The only SVC: the return from the sandbox. Checks that it comes from the instruction
 * before sandbox_svc_return; any other SVC goes to the fault trap. */
void SVC_Handler(void) __attribute__((naked));
void SVC_Handler(void)
{
  __asm volatile(
    "tst   lr, #4                  \n"
    "ite   eq                      \n"
    "mrseq r0, msp                 \n"
    "mrsne r0, psp                 \n"
    "ldr   r1, [r0, #24]           \n"   /* stacked PC: the instruction after the SVC */
    "ldr   r2, =sandbox_svc_return \n"
    "orr   r1, r1, #1              \n"
    "orr   r2, r2, #1              \n"
    "cmp   r1, r2                  \n"
    "bne   fault_trap              \n"
    "mrs   r1, control             \n"
    "bic   r1, r1, #1              \n"   /* nPRIV = 0 */
    "msr   control, r1             \n"
    "isb                           \n"
    "bx    lr                      \n");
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

uint32_t sandbox_call(sandbox_fn_t fn, void *arg)
{
  calls++;
  __set_PSPLIM((uint32_t)(uintptr_t)&arena[SANDBOX_DATA_SIZE]);
  __set_PSP((uint32_t)(uintptr_t)&arena[SANDBOX_SIZE]);
  __DSB();
  return sandbox_enter(fn, arg);
}
