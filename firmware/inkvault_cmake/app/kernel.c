/* Privilege split: the SVC gate, see kernel.h and kapi.h.
 *
 * A kernel call from unprivileged code:
 *   1. __wrap_<name> (veneer below): privileged callers branch straight to the
 *      function; unprivileged ones execute SVC #number.
 *   2. SVC_Handler / svc_dispatch (Handler mode): reads the number from the SVC
 *      instruction, collects the argument slots (r0-r3 from the exception
 *      frame on the application stack, the rest from above it), runs the checks
 *      of kapi.h, then makes Thread mode privileged and returns into
 *      kcall_tramp on the kernel stack (MSP) with a new exception frame.
 *   3. kcall_tramp (privileged Thread mode, MSP): calls the function with all
 *      slots, then SVC #0x5C.
 *   4. svc_dispatch: copies r0 into the application's frame, wipes the
 *      caller-saved floating-point registers if the kernel used them, makes Thread mode
 *      unprivileged again and returns into the application's own frame.
 * Interrupts run as before during all of this; the kernel's locals stay on the
 * kernel stack. An SVC with an unknown number, a failed check, an SVC from
 * the sandbox other than its return, or a return SVC from anywhere else ends
 * in the fault trap with the caller's frame (vector 11). */
#include "kernel.h"

#include <string.h>

#include "main.h"
#include "mpu.h"
#include "sandbox.h"
#include "fault.h"
#include "mx_spi1.h"
#include "kband.h"
#include "mx_icache.h"
#include "usb_core.h"

/* Headers of the functions in kapi.h (types and sizes for the checks). */
#include "audit.h"
#include "backup.h"
#include "boot_dfu.h"
#include "crypto.h"
#include "devfp.h"
#include "devproof.h"
#include "ecc_p256.h"
#include "entries.h"
#include "kconfirm.h"
#include "link_pairs.h"
#include "link_secure.h"
#include "nvm.h"
#include "otp.h"
#include "otp_entry.h"
#include "power.h"
#include "pwcheck.h"
#include "pvd.h"
#include "rtc_clock.h"
#include "tamp.h"
#include "vault.h"
#include "vlog.h"
#if INKVAULT_FIDO
#include "fido_auth.h"
#endif
#if INKVAULT_CCID
#include "piv.h"
#include "piv_port.h"
#endif

#define KCALL_RETURN  0x5Cu

/* ------------------------------------------------------------------ */
/* Checks                                                              */

enum { KC_NONE = 0, KC_R, KC_W, KC_STR, KC_CUST };
#define KF_NULL  0x80u      /* NULL allowed */
#define KF_LEN   0x40u      /* length from a slot (+ add) */
#define K_NOSLOT 0xFFu

typedef struct {
  uint8_t kind;             /* KC_* | KF_* */
  uint8_t slot;
  uint8_t len_slot;
  uint16_t size;            /* bytes, or the addend with KF_LEN; KC_CUST: check number */
} kchk_t;

#define K_R(s, n)        { KC_R, (s), K_NOSLOT, (uint16_t)(n) }
#define K_W(s, n)        { KC_W, (s), K_NOSLOT, (uint16_t)(n) }
#define K_RO(s, n)       { KC_R | KF_NULL, (s), K_NOSLOT, (uint16_t)(n) }
#define K_WO(s, n)       { KC_W | KF_NULL, (s), K_NOSLOT, (uint16_t)(n) }
#define K_RL(s, l, a)    { KC_R | KF_LEN, (s), (l), (uint16_t)(a) }
#define K_WL(s, l, a)    { KC_W | KF_LEN, (s), (l), (uint16_t)(a) }
#define K_RLO(s, l, a)   { KC_R | KF_LEN | KF_NULL, (s), (l), (uint16_t)(a) }
#define K_WLO(s, l, a)   { KC_W | KF_LEN | KF_NULL, (s), (l), (uint16_t)(a) }
#define K_STR(s)         { KC_STR, (s), K_NOSLOT, 0 }
#define K_STRO(s)        { KC_STR | KF_NULL, (s), K_NOSLOT, 0 }
#define K_CUST(n)        { KC_CUST, 0, K_NOSLOT, (uint16_t)(n) }

enum {
  CK_ENTRY_ID = 1,          /* slot 0: an entry id */
  CK_ENTRY_READ,            /* entry_field: entry id, canonical tag */
  CK_RECORD_READ,           /* vlog_get: entry id, never a smart-card key record */
  CK_ENTRY_FIELDS,          /* entry_fields: id + each wanted field's buffer */
  CK_ENTRY_WRITE,           /* entry_write / entry_update: id, type, the field list */
  CK_SANDBOX,               /* sandbox_call: code in flash, argument in the arena */
  CK_SPI1,                  /* the display SPI handle */
  CK_SPI1_DMA,              /* the display SPI handle, D/C selecting data (kband.h) */
  CK_FAULT_REC,             /* NULL or the kernel's own fault record */
  CK_TAMP_REC,              /* NULL or the kernel's own tamper record */
  CK_ARGV,                  /* argc, argv strings */
  CK_PRINTF,                /* slot 1: console_printf */
  CK_ENTRY_PAIR,            /* slots 0 and 1: entry ids (pwcheck_same) */
};

#define KCHK_MAX 6u
#define KC_SLOTS 12u       /* argument slots: r0-r3 and 8 stack words (kcall_tramp) */
typedef struct {
  void *fn;
  uint8_t slots;
  kchk_t chk[KCHK_MAX];
} kapi_t;

/* The table, indexed by the SVC number. */
#define KAPI_ALL_VENEERS 0
#define KAPI(no, name, slots, ...) extern void __real_##name(void);
#include "kapi.h"
#undef KAPI
#define KAPI(no, name, slots, ...) _Static_assert((slots) <= KC_SLOTS, "too many arguments: " #name);
#include "kapi.h"
#undef KAPI
#define KAPI(no, name, slots, ...) [no] = { (void *)__real_##name, (slots), { __VA_ARGS__ } },
static const kapi_t kapi[256] = {
#include "kapi.h"
};
#undef KAPI

/* The veneers: privileged callers (IPSR != 0 or CONTROL.nPRIV = 0) go straight
 * to the function (stack arguments stay in place), unprivileged ones take the SVC. */
#undef KAPI_ALL_VENEERS
#define KAPI_ALL_VENEERS 1
#define KAPI(no, name, slots, ...)                                   \
  __asm__(".pushsection .text.__wrap_" #name ",\"ax\",%progbits\n"   \
          ".global __wrap_" #name "\n"                               \
          ".type __wrap_" #name ", %function\n"                      \
          ".thumb_func\n"                                            \
          "__wrap_" #name ":\n"                                      \
          "  mrs   r12, ipsr\n"                                      \
          "  cmp   r12, #0\n"                                        \
          "  bne.w __real_" #name "\n"                               \
          "  mrs   r12, control\n"                                   \
          "  tst   r12, #1\n"                                        \
          "  beq.w __real_" #name "\n"                               \
          "  svc   #" #no "\n"                                       \
          "  bx    lr\n"                                             \
          ".size __wrap_" #name ", . - __wrap_" #name "\n"           \
          ".popsection\n");
#include "kapi.h"
#undef KAPI

/* Unprivileged access rights of one address (TT instruction, MPU only: this
 * core has no security extension). */
#define TT_MRVALID (1u << 16)
#define TT_R       (1u << 18)
#define TT_RW      (1u << 19)

static inline uint32_t tt_unpriv(uint32_t addr)
{
  uint32_t r;
  __asm volatile("ttt %0, %1" : "=r"(r) : "r"(addr));
  return r;
}

bool kernel_user_range(const void *p, uint32_t len, bool write)
{
  uint32_t a = (uint32_t)(uintptr_t)p;
  if (len == 0u) len = 1u;
  uint32_t b = a + len - 1u;
  if (b < a) return false;
  uint32_t need = write ? TT_RW : TT_R;
  uint32_t ta = tt_unpriv(a), tb = tt_unpriv(b);
  /* Both ends in the same MPU region (regions are contiguous) with the right. */
  return (ta & TT_MRVALID) != 0u && (tb & TT_MRVALID) != 0u && (ta & 0xFFu) == (tb & 0xFFu) &&
         (ta & need) != 0u && (tb & need) != 0u;
}

/* A NUL-terminated string readable by unprivileged code (at most 1 KB). */
static bool user_string(const char *s)
{
  uint32_t a = (uint32_t)(uintptr_t)s;
  for (uint32_t i = 0; i < 1024u; i++) {
    if (i == 0u || ((a + i) & 31u) == 0u) {     /* every new 32-byte MPU granule */
      if (!kernel_user_range((const void *)(uintptr_t)(a + i), 1u, false)) return false;
    }
    if (s[i] == '\0') return true;
  }
  return false;
}

static bool entry_id_ok(uint32_t id)
{
  return id >= 1u && id < VLOG_ID_ENTRY_END;
}

static bool is_key_record(uint16_t id)
{
  uint8_t type = 0;
  return vlog_exists(id, &type, NULL) && type == ENTRY_KEY;
}

static bool custom_check(uint16_t ck, const uint32_t *a)
{
  switch (ck) {
    case CK_ENTRY_ID:
      return entry_id_ok(a[0]);
    case CK_ENTRY_READ:       /* entry_field(id, tag, ...) */
      /* a[1] canonical: the callee compares the whole register. A smart-card key record
       * gives the application its title only (entries.c, kernel_serving). */
      return entry_id_ok(a[0]) && a[1] <= 0xFFu;
    case CK_RECORD_READ:      /* vlog_get(id, ...) */
      return entry_id_ok(a[0]) && !is_key_record((uint16_t)a[0]);
    case CK_ENTRY_FIELDS: {   /* entry_fields(id, want, count) */
      uint32_t n = a[2];
      if (!entry_id_ok(a[0]) || n == 0u || n > ENTRY_FIELDS_MAX) return false;
      if (!kernel_user_range((const void *)a[1], n * sizeof(entry_want_t), true)) return false;
      const entry_want_t *w = (const entry_want_t *)a[1];
      for (uint32_t i = 0; i < n; i++) {             /* key records: title only (entries.c) */
        if (w[i].max != 0u && !kernel_user_range(w[i].out, w[i].max, true)) return false;
      }
      return true;
    }
    case CK_ENTRY_WRITE: {    /* entry_write / entry_update(uint16_t *id, type, fields, count) */
      if (!kernel_user_range((const void *)a[0], 2u, true)) return false;
      uint16_t id = *(const uint16_t *)a[0];
      uint32_t type = a[1], n = a[3];
      if (id != 0u && (!entry_id_ok(id) || is_key_record(id))) return false;
      if (type == ENTRY_KEY || type > ENTRY_CARD || n > 32u) return false;
      if (n == 0u) return true;
      if (!kernel_user_range((const void *)a[2], n * sizeof(entry_field_desc_t), false)) return false;
      const entry_field_desc_t *f = (const entry_field_desc_t *)a[2];
      for (uint32_t i = 0; i < n; i++) {
        if (f[i].tag == FIELD_CHANGED) return false;   /* the password date is stamped by the kernel only */
        if (f[i].len != 0u && !kernel_user_range(f[i].data, f[i].len, false)) return false;
      }
      return true;
    }
    case CK_SANDBOX: {        /* sandbox_call(fn, arg) */
      uint32_t fn = a[0], arg = a[1], base = (uint32_t)sandbox_base();
      return (fn & 1u) != 0u && fn >= FLASH_BASE && fn < NVM_BASE && arg >= base && arg < base + SANDBOX_DATA_SIZE;
    }
    case CK_SPI1:
      return a[0] == (uint32_t)(uintptr_t)mx_spi1_gethandle();
    case CK_SPI1_DMA:
      return a[0] == (uint32_t)(uintptr_t)mx_spi1_gethandle() && kband_dma_ok();
    case CK_FAULT_REC:
      return a[0] == 0u || a[0] == (uint32_t)(uintptr_t)fault_last();
    case CK_TAMP_REC:
      return a[0] == 0u || a[0] == (uint32_t)(uintptr_t)tamp_last();
    case CK_ARGV: {           /* (argc, argv) */
      uint32_t argc = a[0];
      if (argc > 16u) return false;
      if (argc == 0u) return true;
      if (!kernel_user_range((const void *)a[1], argc * 4u, false)) return false;
      char *const *argv = (char *const *)a[1];
      for (uint32_t i = 0; i < argc; i++) {
        if (!user_string(argv[i])) return false;
      }
      return true;
    }
    case CK_PRINTF:
      return a[1] == (uint32_t)(uintptr_t)console_printf;
    case CK_ENTRY_PAIR:
      return entry_id_ok(a[0]) && entry_id_ok(a[1]);
    default:
      return false;
  }
}

static bool run_checks(const kapi_t *k, const uint32_t *a)
{
  for (uint32_t i = 0; i < KCHK_MAX; i++) {
    const kchk_t *c = &k->chk[i];
    uint8_t kind = c->kind & 0x3Fu;
    if (kind == KC_NONE) continue;
    if (kind == KC_CUST) {
      if (!custom_check(c->size, a)) return false;
      continue;
    }
    const void *p = (const void *)a[c->slot];
    if (p == NULL) {
      if ((c->kind & KF_NULL) != 0u) continue;
      return false;
    }
    if (kind == KC_STR) {
      if (!user_string(p)) return false;
      continue;
    }
    uint32_t len = (c->kind & KF_LEN) != 0u ? a[c->len_slot] + c->size : c->size;
    if (len < c->size) return false;                 /* overflow */
    if (!kernel_user_range(p, len, kind == KC_W)) return false;
  }
  return true;
}

/* ------------------------------------------------------------------ */
/* Gate                                                                */

uint32_t kc_args[KC_SLOTS];  /* read by kcall_tramp */
void *kc_fn;
uint32_t kc_msp;            /* kernel stack at the call: the trampoline frame goes below it */
uint32_t kc_exc;            /* the application's EXC_RETURN */
static uint32_t *kc_frame;  /* the application's exception frame */
static bool kc_active;
static uint32_t ncalls;
static uint32_t ncount[256];   /* kernel calls per number (console: mpu calls) */
static bool app_started;

void kcall_tramp(void) __attribute__((naked, noreturn));
void kcall_tramp_ret(void);

void kcall_tramp(void)
{
  __asm volatile(
    "ldr   r12, =kc_args           \n"
    "sub   sp, sp, #32             \n"   /* slots 4..11 on the stack, as the caller had them */
    "ldr   r0, [r12, #16]          \n"
    "str   r0, [sp, #0]           \n"
    "ldr   r0, [r12, #20]          \n"
    "str   r0, [sp, #4]           \n"
    "ldr   r0, [r12, #24]          \n"
    "str   r0, [sp, #8]           \n"
    "ldr   r0, [r12, #28]          \n"
    "str   r0, [sp, #12]           \n"
    "ldr   r0, [r12, #32]          \n"
    "str   r0, [sp, #16]           \n"
    "ldr   r0, [r12, #36]          \n"
    "str   r0, [sp, #20]           \n"
    "ldr   r0, [r12, #40]          \n"
    "str   r0, [sp, #24]           \n"
    "ldr   r0, [r12, #44]          \n"
    "str   r0, [sp, #28]           \n"
    "ldr   r0, [r12, #0]           \n"
    "ldr   r1, [r12, #4]           \n"
    "ldr   r2, [r12, #8]           \n"
    "ldr   r3, [r12, #12]          \n"
    "ldr   r12, =kc_fn             \n"
    "ldr   r12, [r12]              \n"
    "blx   r12                     \n"
    "add   sp, sp, #32             \n"
    "svc   #0x5C                   \n"
    ".global kcall_tramp_ret       \n"
    ".thumb_func                   \n"
    "kcall_tramp_ret:              \n"
    "b     fault_trap              \n");
}

static void fp_wipe(void)
{
  /* s0-s15 only: s16-s31 are callee-saved, the kernel function restored them and they
   * belong to the application. */
  static const uint32_t zero[16];
  __asm volatile("vldm %0, {s0-s15}  \n"
                 "vmsr fpscr, %1     \n" : : "r"(zero), "r"(0u) : "memory");
}

/* Called by SVC_Handler with the stacked frame and EXC_RETURN. Returns
 * 0 = plain return, 1 = enter the kernel thread, 2 = back to the application,
 * 3 = fault. */
uint32_t svc_dispatch(uint32_t *f, uint32_t exc)
{
  uint32_t pc = f[6];
  if ((exc & 0x8u) == 0u) return 3u;                         /* SVC in Handler mode */
  if ((exc & 0x4u) != 0u) {                                  /* from the process stack */
    if (sandbox_active()) {
      if ((pc | 1u) != ((uint32_t)(uintptr_t)sandbox_svc_return | 1u)) return 3u;
      __set_CONTROL(__get_CONTROL() & ~CONTROL_nPRIV_Msk);
      return 0u;
    }
    if (kc_active || pc < FLASH_BASE + 2u || pc >= NVM_BASE) return 3u;
    uint16_t insn = *(const uint16_t *)(uintptr_t)(pc - 2u);
    uint8_t no = (uint8_t)insn;
    if ((insn & 0xFF00u) != 0xDF00u) return 3u;
    const kapi_t *k = &kapi[no];
    if (k->fn == NULL) return 3u;
    kc_args[0] = f[0];
    kc_args[1] = f[1];
    kc_args[2] = f[2];
    kc_args[3] = f[3];
    for (uint32_t i = 4u; i < KC_SLOTS; i++) kc_args[i] = 0u;
    if (k->slots > 4u) {
      /* Stack arguments sit above the frame: basic 8 words or with the FP state 26,
       * plus one word of alignment when xPSR bit 9 says so. */
      const uint32_t *sa = f + (((exc & 0x10u) != 0u) ? 8u : 26u) + (((f[7] >> 9) & 1u) != 0u ? 1u : 0u);
      uint32_t n = (uint32_t)k->slots - 4u;
      if (n > KC_SLOTS - 4u || !kernel_user_range(sa, n * 4u, false)) return 3u;
      for (uint32_t i = 0; i < n; i++) kc_args[4u + i] = sa[i];
    }
    if (!run_checks(k, kc_args)) return 3u;
    kc_fn = k->fn;
    kc_frame = f;
    kc_exc = exc;
    kc_active = true;
    ncalls++;
    ncount[no]++;
    __set_CONTROL(__get_CONTROL() & ~CONTROL_nPRIV_Msk);     /* Thread mode privileged */
    return 1u;
  }
  /* From the main stack: only the kernel thread's return. */
  if (!kc_active || (pc | 1u) != ((uint32_t)(uintptr_t)kcall_tramp_ret | 1u)) return 3u;
  kc_frame[0] = f[0];
  kc_frame[1] = 0u;
  if ((exc & 0x10u) == 0u) fp_wipe();                        /* the kernel used the FPU */
  for (uint32_t i = 0; i < KC_SLOTS; i++) kc_args[i] = 0u;
  kc_active = false;
  __set_CONTROL(__get_CONTROL() | CONTROL_nPRIV_Msk);        /* Thread mode unprivileged again */
  return 2u;
}

void SVC_Handler(void) __attribute__((naked));
void SVC_Handler(void)
{
  __asm volatile(
    "tst   lr, #4                  \n"
    "ite   eq                      \n"
    "mrseq r0, msp                 \n"
    "mrsne r0, psp                 \n"
    "mov   r1, lr                  \n"
    "push  {r0, lr}                \n"
    "bl    svc_dispatch            \n"
    "pop   {r1, lr}                \n"
    "cmp   r0, #1                  \n"
    "beq   1f                      \n"
    "cmp   r0, #2                  \n"
    "beq   2f                      \n"
    "cmp   r0, #0                  \n"
    "bne   fault_trap              \n"   /* LR is the EXC_RETURN: the record shows the caller */
    "bx    lr                      \n"
    "1:                            \n"   /* enter: a basic frame on MSP into kcall_tramp */
    "ldr   r1, =kc_msp             \n"
    "mov   r2, sp                  \n"
    "str   r2, [r1]                \n"
    "bic   r2, r2, #7              \n"   /* AAPCS: 8-byte aligned kernel stack */
    "sub   r2, r2, #32             \n"
    "mov   sp, r2                  \n"
    "ldr   r2, =kcall_tramp        \n"
    "bic   r2, r2, #1              \n"
    "str   r2, [sp, #24]           \n"
    "mov   r2, #0x01000000         \n"
    "str   r2, [sp, #28]           \n"
    "orr   lr, lr, #0x10           \n"   /* basic frame */
    "bic   lr, lr, #0x4            \n"   /* Thread mode on MSP */
    "bx    lr                      \n"
    "2:                            \n"   /* return: drop the kernel thread, resume the application */
    "ldr   r1, =kc_msp             \n"
    "ldr   r2, [r1]                \n"
    "msr   msp, r2                 \n"
    "ldr   r1, =kc_exc             \n"
    "ldr   lr, [r1]                \n"
    "bx    lr                      \n");
}

/* ------------------------------------------------------------------ */
/* Start of the application                                            */

extern uint32_t __app_stack_limit__[];
extern uint32_t __app_stack_top__[];
#define APP_STACK_PAINT 0xC5C5C5C5u

/* USB: the interrupt is acknowledged here (masked) and handled by the application
 * in its loop (usb_service), so the USB stack never runs privileged. The vector
 * table is copied to RAM with this stub in place of the generated handler. */
#define VECTORS 128u
static uint32_t ram_vectors[VECTORS] __attribute__((aligned(512)));

static void usb_irq_defer(void)
{
  NVIC_DisableIRQ(USB_DRD_FS_IRQn);
  usb_irq_pending = true;
}

void kernel_init(void)
{
  const uint32_t *flash_vectors = (const uint32_t *)SCB->VTOR;
  for (uint32_t i = 0; i < VECTORS; i++) ram_vectors[i] = (i < 16u + 99u) ? flash_vectors[i] : 0u;
  ram_vectors[16u + (uint32_t)USB_DRD_FS_IRQn] = (uint32_t)(uintptr_t)usb_irq_defer;
  __DMB();
  SCB->VTOR = (uint32_t)(uintptr_t)ram_vectors;
  __DSB();
  __ISB();
  /* TIM2 free-running at SYSCLK for cycles_now() (cycles.h). */
  RCC->APB1LENR |= RCC_APB1LENR_TIM2EN;
  (void)RCC->APB1LENR;
  TIM2->PSC = 0u;
  TIM2->ARR = 0xFFFFFFFFu;
  TIM2->EGR = TIM_EGR_UG;
  TIM2->CR1 = TIM_CR1_CEN;
  /* No lazy floating-point stacking: an exception saves the FP state at once, so a
   * kernel call can always give the application its own registers back. */
  FPU->FPCCR &= ~FPU_FPCCR_LSPEN_Msk;
  kconfirm_init();   /* lock the button pins' configuration: only real presses confirm (kconfirm.h) */
}

/* Drop to unprivileged Thread mode on PSP and call loop: no register value of the
 * privileged start-up reaches the application. */
static void start_unprivileged(void (*loop)(void)) __attribute__((naked, noreturn));
static void start_unprivileged(void (*loop)(void))
{
  __asm volatile(
    "mov   r12, r0                 \n"
    "mov   r0, #0                  \n"
    "vmov  d0, r0, r0              \n"
    "vmov  d1, r0, r0              \n"
    "vmov  d2, r0, r0              \n"
    "vmov  d3, r0, r0              \n"
    "vmov  d4, r0, r0              \n"
    "vmov  d5, r0, r0              \n"
    "vmov  d6, r0, r0              \n"
    "vmov  d7, r0, r0              \n"
    "vmov  d8, r0, r0              \n"
    "vmov  d9, r0, r0              \n"
    "vmov  d10, r0, r0             \n"
    "vmov  d11, r0, r0             \n"
    "vmov  d12, r0, r0             \n"
    "vmov  d13, r0, r0             \n"
    "vmov  d14, r0, r0             \n"
    "vmov  d15, r0, r0             \n"
    "vmsr  fpscr, r0               \n"
    "mrs   r1, control             \n"
    "orr   r1, r1, #3              \n"   /* nPRIV = 1, SPSEL = 1: unprivileged on PSP */
    "msr   control, r1             \n"
    "isb                           \n"
    "mov   r1, #0                  \n"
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
    "mov   lr, #0                  \n"
    "blx   r12                     \n"
    "1: b  1b                      \n");
}

void kernel_start_app(void (*loop)(void))
{
  for (uint32_t *p = __app_stack_limit__; p < __app_stack_top__; p++) *p = APP_STACK_PAINT;
  __set_PSPLIM(0u);
  __set_PSP((uint32_t)(uintptr_t)__app_stack_top__);
  __set_PSPLIM((uint32_t)(uintptr_t)__app_stack_limit__);
  app_started = true;
  __DSB();
  start_unprivileged(loop);
}

bool kernel_serving(const void *fn)
{
  return kc_active && kc_fn == fn;
}

bool kernel_app_started(void)
{
  return app_started;
}

uint32_t kernel_calls(void)
{
  return ncalls;
}

uint32_t kernel_call_top(uint32_t *out, uint32_t bytes, bool reset)
{
  /* The most frequent kernel calls as (number, count) pairs, highest first. */
  uint32_t n = bytes / 8u, got = 0;
  uint32_t taken[256 / 32] = { 0 };
  for (; got < n; got++) {
    uint32_t best = 0, best_no = 0;
    for (uint32_t i = 1; i < 256u; i++) {
      if ((taken[i / 32u] & (1u << (i % 32u))) == 0u && ncount[i] > best) { best = ncount[i]; best_no = i; }
    }
    if (best == 0u) break;
    taken[best_no / 32u] |= 1u << (best_no % 32u);
    out[2u * got] = best_no;
    out[2u * got + 1u] = best;
  }
  if (reset) {
    for (uint32_t i = 0; i < 256u; i++) ncount[i] = 0u;
  }
  return got;
}

void kernel_usb_irq(bool on)
{
  if (on) {
    NVIC_EnableIRQ(USB_DRD_FS_IRQn);
  } else {
    NVIC_DisableIRQ(USB_DRD_FS_IRQn);
  }
}

void kernel_reset(void)
{
  NVIC_SystemReset();
}

bool kernel_icache(int on)
{
  hal_icache_handle_t *h = mx_icache_gethandle();
  return (on ? HAL_ICACHE_Start(h, HAL_ICACHE_IT_NONE) : HAL_ICACHE_Stop(h)) == HAL_OK;
}

uint32_t kernel_app_stack_size(void)
{
  return (uint32_t)((uintptr_t)__app_stack_top__ - (uintptr_t)__app_stack_limit__);
}

void kernel_stack_report(uint32_t *kernel_used, uint32_t *app_used)
{
  *kernel_used = fault_stack_used();
  const uint32_t *p = __app_stack_limit__;
  while (p < __app_stack_top__ && *p == APP_STACK_PAINT) p++;
  *app_used = (uint32_t)((uintptr_t)__app_stack_top__ - (uintptr_t)p);
}
