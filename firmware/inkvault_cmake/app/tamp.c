/* See tamp.h. */
#include "tamp.h"

#include <stdio.h>
#include <string.h>

#include "console.h"
#include "fault.h"
#include "main.h"
#include "rtc_clock.h"
#include "secret_ram.h"

#define REC_MAGIC      0x7A4D0000u   /* BKP23R high half */
#define REC_MAGIC_MASK 0xFFFF0000u
#define F_SIMULATED    0x0001u
#define F_AT_BOOT      0x0002u
#define F_VIA_FAULT    0x0004u
#define F_BKP_ERASED   0x0008u
#define F_SRAM2_ERASED 0x0010u

#define BKP_CANARY     0xC4A9E5A1u   /* BKP20R while no event happened */
#define SRAM2_CANARY   0x5EC2E7A5u

#define SOURCES (TAMP_CR1_ITAMP4E | TAMP_CR1_ITAMP5E | TAMP_CR1_ITAMP9E)
#define ALL_FLAGS (TAMP_SR_TAMP1F | TAMP_SR_TAMP2F | TAMP_SR_TAMP3F | TAMP_SR_ITAMP3F | TAMP_SR_ITAMP4F | \
                   TAMP_SR_ITAMP5F | TAMP_SR_ITAMP6F | TAMP_SR_ITAMP9F | TAMP_SR_ITAMP11F)

extern uint32_t __sram2_start__;
extern uint32_t __sram2_end__;

static volatile uint32_t sram2_canary SECRET_RAM;
static tamp_record_t last;
static bool have_last;

/* Record of an event, written after the erase (the flag is cleared first). */
static void store(uint32_t sr, uint32_t flags)
{
  if (TAMP->BKP20R == 0u) flags |= F_BKP_ERASED;
  if (sram2_canary == 0u) flags |= F_SRAM2_ERASED;
  uint32_t t = 0;
  uint16_t ms;
  if (rtc_clock_is_set()) (void)rtc_clock_get_unix(&t, &ms);
  TAMP->BKP21R = t;
  TAMP->BKP22R = sr;
  TAMP->BKP23R = REC_MAGIC | flags;
  __DSB();
}

static void respond(uint32_t sr, uint32_t flags) __attribute__((noreturn));
static void respond(uint32_t sr, uint32_t flags)
{
  __disable_irq();
  store(sr, flags);
  RCC->AHB1ENR |= RCC_AHB1ENR_RAMCFGEN;
  (void)RCC->AHB1ENR;
  fault_wipe_reset();
}

void TAMP_IRQHandler(void)
{
  uint32_t sr = TAMP->SR & ALL_FLAGS;
  TAMP->SCR = sr;               /* SRAM2 and the backup registers are accessible again */
  __DSB();
  respond(sr, 0u);
}

void tamp_note_from_fault(void)
{
  uint32_t sr = TAMP->SR & ALL_FLAGS;
  if (sr == 0u) return;
  TAMP->SCR = sr;
  __DSB();
  store(sr, F_VIA_FAULT);
}

bool tamp_init(void)
{
  /* RTC domain access is already on (rtc_clock_init). */
  uint32_t sr = TAMP->SR & ALL_FLAGS;
  if (sr != 0u) {                         /* event while in reset / Standby: SRAM2 is blocked now */
    TAMP->SCR = sr;
    __DSB();
    if ((TAMP->BKP23R & REC_MAGIC_MASK) != REC_MAGIC) store(sr, F_AT_BOOT);
  }
  uint32_t w = TAMP->BKP23R;
  have_last = (w & REC_MAGIC_MASK) == REC_MAGIC;
  if (have_last) {
    last.unix_s = TAMP->BKP21R;
    last.sources = TAMP->BKP22R;
    last.simulated = (w & F_SIMULATED) != 0u;
    last.at_boot = (w & F_AT_BOOT) != 0u;
    last.via_fault = (w & F_VIA_FAULT) != 0u;
    last.bkp_erased = (w & F_BKP_ERASED) != 0u;
    last.sram2_erased = (w & F_SRAM2_ERASED) != 0u;
  }
  TAMP->BKP21R = 0u;
  TAMP->BKP22R = 0u;
  TAMP->BKP23R = 0u;

  memset(&__sram2_start__, 0, (size_t)((uintptr_t)&__sram2_end__ - (uintptr_t)&__sram2_start__));
  sram2_canary = SRAM2_CANARY;
  TAMP->BKP20R = BKP_CANARY;

  RCC->CR1 |= RCC_CR1_HSECSSON;           /* HSE monitor for ITAMP4 (resets with the chip) */
  TAMP->CR3 = 0u;                         /* all internal sources in confirmed mode */
  TAMP->CR2 &= ~(TAMP_CR2_TAMP1POM | TAMP_CR2_TAMP2POM | TAMP_CR2_TAMP3POM | TAMP_CR2_BKBLOCK);
  TAMP->CR1 = SOURCES;                    /* no external input, no LSE / debug monitor */
  TAMP->IER = SOURCES;
  NVIC_ClearPendingIRQ(TAMP_IRQn);
  NVIC_SetPriority(TAMP_IRQn, 0);         /* above everything else */
  NVIC_EnableIRQ(TAMP_IRQn);
  return have_last;
}

const tamp_record_t *tamp_last(void)
{
  return have_last ? &last : NULL;
}

void tamp_forget(void)
{
  have_last = false;
}

void tamp_print(const tamp_record_t *r)
{
  char names[96];
  if (r == NULL) {
    console_puts("no tamper event recorded\n");
    return;
  }
  console_printf("tamper (%s)%s%s%s\n", tamp_source_names(r->sources, names, sizeof(names)),
                 r->simulated ? ", simulated input" : "", r->at_boot ? ", found at start" : "",
                 r->via_fault ? ", found by the fault trap" : "");
  if (r->unix_s != 0u) {
    rtc_datetime_t dt;
    rtc_unix_to_datetime(r->unix_s, &dt);
    console_printf("         at %04u-%02u-%02u %02u:%02u:%02u UTC; ", dt.year, dt.month, dt.day, dt.hour, dt.min,
                   dt.sec);
  } else {
    console_puts("         time unknown; ");
  }
  console_printf("hardware erase: backup registers %s, SRAM2 %s; then all SRAM wiped, reset\n",
                 r->bkp_erased ? "yes" : "NO", r->sram2_erased ? "yes" : "NO");
}

uint32_t tamp_enabled_sources(void)
{
  return TAMP->CR1;
}

uint32_t tamp_status(void)
{
  return TAMP->SR & ALL_FLAGS;
}

const char *tamp_source_names(uint32_t sr, char *buf, uint32_t len)
{
  static const struct { uint32_t bit; const char *name; } n[] = {
    { TAMP_SR_TAMP1F, "input 1" }, { TAMP_SR_TAMP2F, "input 2" }, { TAMP_SR_TAMP3F, "input 3" },
    { TAMP_SR_ITAMP3F, "LSE clock" }, { TAMP_SR_ITAMP4F, "HSE clock" }, { TAMP_SR_ITAMP5F, "RTC overflow" },
    { TAMP_SR_ITAMP6F, "debug access" }, { TAMP_SR_ITAMP9F, "crypto fault" }, { TAMP_SR_ITAMP11F, "watchdog" },
  };
  uint32_t used = 0;
  buf[0] = '\0';
  for (uint32_t i = 0; i < sizeof(n) / sizeof(n[0]); i++) {
    if ((sr & n[i].bit) == 0u) continue;
    int k = snprintf(buf + used, len - used, "%s%s", used ? ", " : "", n[i].name);
    if (k < 0 || (uint32_t)k >= len - used) break;
    used += (uint32_t)k;
  }
  if (used == 0u) snprintf(buf, len, "none");
  return buf;
}

void tamp_test_ext(void)
{
  __disable_irq();
  TAMP->CR2 |= TAMP_CR2_BKERASE;          /* the same hardware erase a confirmed tamper starts */
  __DSB();
  respond(TAMP_SR_TAMP1F, F_SIMULATED);
}

bool tamp_test_rtc_overflow(void)
{
  return rtc_clock_set_unix(4102444798u); /* 2099-12-31 23:59:58 UTC: the calendar wraps in 2 s */
}

void tamp_test_debug(void)
{
  TAMP->CR1 |= TAMP_CR1_ITAMP6E;
  TAMP->IER |= TAMP_IER_ITAMP6IE;
}
