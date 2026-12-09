/* Fault trap: record, wipe all SRAM, reset. See fault.h. */
#include "fault.h"

#include <stdlib.h>
#include <string.h>

#include "console.h"
#include "main.h"
#include "tamp.h"

#ifndef INKVAULT_DEV_COMMANDS
#define INKVAULT_DEV_COMMANDS 0
#endif

/* Backup registers 24..31 hold the record; word 0 is written last. */
#define REC_MAGIC      0xFA170000u   /* high half of BKP24R; low byte = vector */
#define REC_MAGIC_MASK 0xFFFF0000u
#define REC_FRAMED     0x00008000u

#define SRAM_START     SRAM1_BASE
#define SRAM_END       (SRAM2_BASE + SRAM2_SIZE)

/* RAMCFG base, spelled out for the assembly below. */
#define RAMCFG_ADDR_HI "0x4002"
#define RAMCFG_ADDR_LO "0x6000"
_Static_assert(RAMCFG_SRAM1_BASE == 0x40026000UL, "RAMCFG address");
_Static_assert(RAMCFG_SRAM2_BASE == RAMCFG_SRAM1_BASE + 0x40UL, "RAMCFG SRAM2 offset");

#define FAULT_STACK_WORDS 256u       /* 1 KB, only used by fault_capture(); see the trap */
#define STACK_PAINT       0x5AA5C33Cu

/* Linker symbols of the main stack (.stack section). */
extern uint32_t __StackLimit;
extern uint32_t __StackTop;

/* Private stack for the trap. Not static: the trap's assembly refers to it. */
_Static_assert(FAULT_STACK_WORDS * 4u == 1024u, "the trap's assembly adds 1024");
uint32_t fault_stack[FAULT_STACK_WORDS] __attribute__((aligned(8), used));

static fault_record_t last;
static bool have_last;

void fault_capture(uint32_t ipsr, uint32_t exc_return, uint32_t sp) __attribute__((noreturn, used));

/* ------------------------------------------------------------------ */
/* The trap                                                            */

/* Entered as an exception handler (LR = EXC_RETURN) or called from C (the
 * NMI handler). Uses no stack: MSPLIM is cleared first because a stack
 * overflow (UsageFault STKOF) leaves MSP at the limit. */
__attribute__((naked, noreturn)) void fault_trap(void)
{
  __asm volatile(
    "cpsid i                         \n"
    "mrs   r0, ipsr                  \n"
    "mov   r1, lr                    \n"
    "tst   r1, #4                    \n"
    "ite   eq                        \n"
    "mrseq r2, msp                   \n"
    "mrsne r2, psp                   \n"
    "movs  r3, #0                    \n"
    "msr   msplim, r3                \n"
    "movw  r3, #:lower16:fault_stack \n"
    "movt  r3, #:upper16:fault_stack \n"
    "add   r3, r3, #1024             \n"   /* FAULT_STACK_WORDS * 4 */
    "msr   msp, r3                   \n"
    "isb                             \n"
    "b     fault_capture             \n");
}

void HardFault_Handler(void) __attribute__((noreturn, alias("fault_trap")));
void MemManage_Handler(void) __attribute__((noreturn, alias("fault_trap")));
void BusFault_Handler(void) __attribute__((noreturn, alias("fault_trap")));
void UsageFault_Handler(void) __attribute__((noreturn, alias("fault_trap")));
void Default_IRQHandler_Hook(void) __attribute__((noreturn, alias("fault_trap")));

void fault_capture(uint32_t ipsr, uint32_t exc_return, uint32_t sp)
{
  uint32_t pc = 0, lr = 0, xpsr = 0, flags = 0;
  /* A real exception frame only if we came in as a handler and the frame
   * lies inside SRAM (a wild SP would fault again here). */
  if ((exc_return >> 24) == 0xFFu && (sp & 3u) == 0u && sp >= SRAM_START && sp <= SRAM_END - 32u) {
    const volatile uint32_t *frame = (const volatile uint32_t *)sp;
    lr = frame[5];
    pc = frame[6];
    xpsr = frame[7];
    flags = REC_FRAMED;
  } else {
    pc = exc_return;   /* called from C: the caller's return address */
  }
  uint32_t cfsr = SCB->CFSR;
  uint32_t addr = 0;
  if (cfsr & SCB_CFSR_MMARVALID_Msk) {
    addr = SCB->MMFAR;
  } else if (cfsr & SCB_CFSR_BFARVALID_Msk) {
    addr = SCB->BFAR;
  }

  /* RTC domain: APB clock and write access (normally done at start already). */
  RCC->APB3ENR |= RCC_APB3ENR_RTCAPBEN;
  (void)RCC->APB3ENR;
  PWR->RTCCR |= PWR_RTCCR_DRTCP;
  tamp_note_from_fault();   /* a tamper flag blocks the backup registers and SRAM2 */
  TAMP->BKP25R = pc;
  TAMP->BKP26R = lr;
  TAMP->BKP27R = xpsr;
  TAMP->BKP28R = cfsr;
  TAMP->BKP29R = SCB->HFSR;
  TAMP->BKP30R = addr;
  TAMP->BKP31R = sp;
  TAMP->BKP24R = REC_MAGIC | flags | (ipsr & 0xFFu);
  __DSB();

  RCC->AHB1ENR |= RCC_AHB1ENR_RAMCFGEN;
  (void)RCC->AHB1ENR;
  fault_wipe_reset();
}

/* Erase SRAM1 and SRAM2 with the RAMCFG hardware erase, then reset.
 * Registers only: the stack is erased under our feet. */
void fault_wipe_reset(void)
{
  __asm volatile(
    "movw  r0, #" RAMCFG_ADDR_LO "  \n"
    "movt  r0, #" RAMCFG_ADDR_HI "  \n"
    "movs  r1, #0xCA             \n"
    "movs  r2, #0x53             \n"
    /* unlock and start both erases */
    "str   r1, [r0, #0x28]       \n"   /* M1ERKEYR */
    "str   r2, [r0, #0x28]       \n"
    "ldr   r3, [r0, #0x00]       \n"   /* M1CR.SRAMER */
    "orr   r3, r3, #0x100        \n"
    "str   r3, [r0, #0x00]       \n"
    "str   r1, [r0, #0x68]       \n"   /* M2ERKEYR */
    "str   r2, [r0, #0x68]       \n"
    "ldr   r3, [r0, #0x40]       \n"   /* M2CR.SRAMER */
    "orr   r3, r3, #0x100        \n"
    "str   r3, [r0, #0x40]       \n"
    "1:                          \n"
    "ldr   r3, [r0, #0x08]       \n"   /* M1ISR.SRAMBUSY */
    "ldr   r1, [r0, #0x48]       \n"   /* M2ISR.SRAMBUSY */
    "orr   r3, r3, r1            \n"
    "tst   r3, #0x100            \n"
    "bne   1b                    \n"
    "dsb                         \n"
    /* system reset */
    "movw  r0, #0xED0C           \n"
    "movt  r0, #0xE000           \n"
    "movw  r1, #0x0004           \n"
    "movt  r1, #0x05FA           \n"
    "str   r1, [r0]              \n"
    "dsb                         \n"
    "2:                          \n"
    "b     2b                    \n");
}

/* ------------------------------------------------------------------ */

bool fault_init(void)
{
  SCB->SHCSR |= SCB_SHCSR_MEMFAULTENA_Msk | SCB_SHCSR_BUSFAULTENA_Msk | SCB_SHCSR_USGFAULTENA_Msk;

  RCC->APB3ENR |= RCC_APB3ENR_RTCAPBEN;
  (void)RCC->APB3ENR;
  uint32_t w0 = TAMP->BKP24R;
  if ((w0 & REC_MAGIC_MASK) != REC_MAGIC) {
    return false;
  }
  last.vector = (uint8_t)(w0 & 0xFFu);
  last.framed = (w0 & REC_FRAMED) != 0u;
  last.pc = TAMP->BKP25R;
  last.lr = TAMP->BKP26R;
  last.xpsr = TAMP->BKP27R;
  last.cfsr = TAMP->BKP28R;
  last.hfsr = TAMP->BKP29R;
  last.addr = TAMP->BKP30R;
  last.sp = TAMP->BKP31R;
  have_last = true;
  PWR->RTCCR |= PWR_RTCCR_DRTCP;
  TAMP->BKP24R = 0;
  TAMP->BKP25R = 0;
  TAMP->BKP26R = 0;
  TAMP->BKP27R = 0;
  TAMP->BKP28R = 0;
  TAMP->BKP29R = 0;
  TAMP->BKP30R = 0;
  TAMP->BKP31R = 0;
  return true;
}

const fault_record_t *fault_last(void)
{
  return have_last ? &last : NULL;
}

void fault_forget(void)
{
  have_last = false;
  memset(&last, 0, sizeof(last));
}

const char *fault_vector_name(uint8_t vector)
{
  switch (vector) {
    case 2: return "NMI";
    case 3: return "HardFault";
    case 4: return "MemManage";
    case 5: return "BusFault";
    case 6: return "UsageFault";
    case 11: return "SVCall (not from the sandbox return)";
    case 7: return "SecureFault";
    default: return vector >= 16u ? "IRQ" : "exception";
  }
}

/* Names of the set CFSR/HFSR bits that matter. */
static void print_causes(uint32_t cfsr, uint32_t hfsr)
{
  static const struct { uint32_t bit; const char *name; } bits[] = {
    { SCB_CFSR_IACCVIOL_Msk, "IACCVIOL" },     { SCB_CFSR_DACCVIOL_Msk, "DACCVIOL" },
    { SCB_CFSR_MUNSTKERR_Msk, "MUNSTKERR" },   { SCB_CFSR_MSTKERR_Msk, "MSTKERR" },
    { SCB_CFSR_IBUSERR_Msk, "IBUSERR" },       { SCB_CFSR_PRECISERR_Msk, "PRECISERR" },
    { SCB_CFSR_IMPRECISERR_Msk, "IMPRECISERR" }, { SCB_CFSR_UNSTKERR_Msk, "UNSTKERR" },
    { SCB_CFSR_STKERR_Msk, "STKERR" },         { SCB_CFSR_UNDEFINSTR_Msk, "UNDEFINSTR" },
    { SCB_CFSR_INVSTATE_Msk, "INVSTATE" },     { SCB_CFSR_INVPC_Msk, "INVPC" },
    { SCB_CFSR_NOCP_Msk, "NOCP" },             { SCB_CFSR_STKOF_Msk, "STKOF" },
    { SCB_CFSR_UNALIGNED_Msk, "UNALIGNED" },   { SCB_CFSR_DIVBYZERO_Msk, "DIVBYZERO" },
  };
  for (size_t i = 0; i < sizeof(bits) / sizeof(bits[0]); i++) {
    if (cfsr & bits[i].bit) {
      console_printf(" %s", bits[i].name);
    }
  }
  if (hfsr & SCB_HFSR_FORCED_Msk) {
    console_puts(" FORCED");
  }
  if (hfsr & SCB_HFSR_VECTTBL_Msk) {
    console_puts(" VECTTBL");
  }
}

void fault_print(const fault_record_t *r)
{
  if (r->vector >= 16u) {
    console_printf("IRQ %u without a handler", (unsigned)(r->vector - 16u));
  } else {
    console_printf("%s", fault_vector_name(r->vector));
  }
  console_printf(" at PC 0x%08lX%s, LR 0x%08lX, SP 0x%08lX\n", (unsigned long)r->pc,
                 r->framed ? "" : " (caller)", (unsigned long)r->lr, (unsigned long)r->sp);
  console_printf("         CFSR 0x%08lX HFSR 0x%08lX", (unsigned long)r->cfsr, (unsigned long)r->hfsr);
  if (r->addr != 0u) {
    console_printf(" addr 0x%08lX", (unsigned long)r->addr);
  }
  print_causes(r->cfsr, r->hfsr);
  console_puts("\n");
}

/* ------------------------------------------------------------------ */
/* Stack high-water mark                                               */

void fault_stack_paint(void)
{
  uint32_t *p = &__StackLimit;
  uint32_t *end = (uint32_t *)(__get_MSP() - 64u);   /* stay clear of the live frames */
  while (p < end) {
    *p++ = STACK_PAINT;
  }
}

uint32_t fault_stack_used(void)
{
  const uint32_t *p = &__StackLimit;
  const uint32_t *top = &__StackTop;
  while (p < top && *p == STACK_PAINT) {
    p++;
  }
  return (uint32_t)((const uint8_t *)top - (const uint8_t *)p);
}

uint32_t fault_stack_size(void)
{
  return (uint32_t)((const uint8_t *)&__StackTop - (const uint8_t *)&__StackLimit);
}

/* ------------------------------------------------------------------ */
/* Console                                                             */

#if INKVAULT_DEV_COMMANDS
static volatile uint32_t recurse_sink;

/* Deep recursion until the stack limit (MSPLIM) stops it: UsageFault STKOF. */
static uint32_t overflow(uint32_t depth)
{
  volatile uint8_t pad[128];
  pad[0] = (uint8_t)depth;
  if (depth < 1000000u) {
    recurse_sink += overflow(depth + 1u);
  }
  return pad[0];
}
#endif

void fault_cmd(int argc, char **argv)
{
  if (argc >= 2 && strcmp(argv[1], "clear") == 0) {
    fault_forget();
    console_puts("fault record cleared\n");
    return;
  }
#if INKVAULT_DEV_COMMANDS
  if (argc >= 3 && strcmp(argv[1], "test") == 0) {
    console_printf("fault test %s: the board wipes its RAM and resets\n", argv[2]);
    HAL_Delay(20);                                       /* let the USB console send the line */
    if (strcmp(argv[2], "read") == 0) {
      (void)*(volatile uint32_t *)0x0FFFFFF0u;           /* unmapped: precise BusFault */
    } else if (strcmp(argv[2], "undef") == 0) {
      __asm volatile("udf #0");                          /* UsageFault UNDEFINSTR */
    } else if (strcmp(argv[2], "stack") == 0) {
      recurse_sink = overflow(0);                        /* UsageFault STKOF */
    } else if (strcmp(argv[2], "irq") == 0) {
      NVIC_EnableIRQ(WWDG_IRQn);                         /* no handler: default vector */
      NVIC_SetPendingIRQ(WWDG_IRQn);
      __DSB();
      __ISB();
    }
    console_puts("no fault (unknown test?)\n");
    return;
  }
#endif
  if (argc >= 2) {
    console_printf("usage: fault [clear%s]\n", INKVAULT_DEV_COMMANDS ? "|test read|undef|stack|irq" : "");
    return;
  }
  const fault_record_t *r = fault_last();
  if (r == NULL) {
    console_puts("last reset: no fault recorded\n");
  } else {
    console_puts("last reset: ");
    fault_print(r);
  }
  console_printf("stack    %lu of %lu bytes used (high-water mark)\n", (unsigned long)fault_stack_used(),
                 (unsigned long)fault_stack_size());
}
