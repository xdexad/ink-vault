/* Standby entry / wake-up handling (RM0522 §8.7.7, §8.10), Stop 0 for the idle main loop (§8.7.5). */
#include "power.h"

#include <stddef.h>

#include "main.h"
#include "mx_rcc.h"
#include "rtc_clock.h"

static bool woke;
static uint32_t wake_flags;
static volatile uint32_t last_activity_ms;

void power_init(void)
{
  woke = (PWR->PMSR & PWR_PMSR_SBF_Msk) != 0u;
  wake_flags = PWR->WUSR;
  PWR->PMCR |= PWR_PMCR_CSSF_Msk;           /* clear SBF / STOPF */
  PWR->WUSCR = 0x7Fu;                       /* clear WUF1..7 */
  PWR->WUCR = 0;                            /* wake-up pins off while running */
  /* GPIOs are configured by now (mx_system_init): release the pull-ups /
   * pull-downs that held the pins during Standby. */
  PWR->IORETR = 0;
  last_activity_ms = HAL_GetTick();
}

bool power_woke_from_standby(void) { return woke; }
uint32_t power_wake_flags(void) { return wake_flags; }

void power_note_activity(void) { last_activity_ms = HAL_GetTick(); }
uint32_t power_idle_ms(void) { return HAL_GetTick() - last_activity_ms; }

void power_enter_standby(void)
{
  __disable_irq();
  SysTick->CTRL = 0;
  for (uint32_t i = 0; i < sizeof(NVIC->ICER) / sizeof(NVIC->ICER[0]); i++) {
    NVIC->ICER[i] = 0xFFFFFFFFu;            /* no interrupt may block the entry */
    NVIC->ICPR[i] = 0xFFFFFFFFu;
  }

  /* BTN4: PA0 = WKUP1 with pull-up, wake on the falling edge (pressed =
   * LOW). Its drive pin PB4 is a JTAG pin: JTAGIORETEN keeps it LOW;
   * IORETEN keeps the other outputs (LEDs off, e-paper CS/RES high). */
  PWR->WUCR = PWR_WUCR_WUPPUPD1_0 | PWR_WUCR_WUPP1_Msk;
  PWR->WUSCR = 0x7Fu;
  PWR->WUCR |= PWR_WUCR_WUPEN1_Msk;
  PWR->IORETR = PWR_IORETR_IORETEN_Msk | PWR_IORETR_JTAGIORETEN_Msk;
  PWR->WUSCR = 0x7Fu;                       /* enabling may flag an event: clear again */

  PWR->PMCR = (PWR->PMCR & ~PWR_PMCR_LPMS_Msk) | PWR_PMCR_LPMS_1;   /* LPMS = 10: Standby */
  SCB->SCR |= SCB_SCR_SLEEPDEEP_Msk;
  __DSB();
  __WFI();
  /* Only reached if Standby was not entered (e.g. a pending event). */
  NVIC_SystemReset();
}

/* Wake-up lines (falling edge): the buttons (pressed = LOW) B4 PA0, B3 PB3, B2 PA4, B1 PH5, or instead of B3 the
 * console's RX pin PA3 (a start bit): both are EXTI line 3, which takes one port. EXTICR port codes: A = 0,
 * B = 1, H = 7. Set up only around a Stop, removed again after it. */
#define WAKE_LINES ((1u << 0) | (1u << 3) | (1u << 4) | (1u << 5))
static const IRQn_Type wake_irq[4] = { EXTI0_IRQn, EXTI3_IRQn, EXTI4_IRQn, EXTI5_IRQn };

static void wake_lines(bool on, bool console_rx)
{
  if (on) {
    uint32_t line3 = console_rx ? 0u : 1u;                                                     /* PA3 or PB3 */
    EXTI->EXTICR[0] = (EXTI->EXTICR[0] & ~(0xFFu | (0xFFu << 24))) | (0u << 0) | (line3 << 24);   /* PA0 */
    EXTI->EXTICR[1] = (EXTI->EXTICR[1] & ~(0xFFu | (0xFFu << 8))) | (0u << 0) | (7u << 8);        /* PA4, PH5 */
    EXTI->FPR1 = WAKE_LINES;
    EXTI->RPR1 = WAKE_LINES;
    EXTI->FTSR1 |= WAKE_LINES;
    EXTI->IMR1 |= WAKE_LINES;
  } else {
    EXTI->IMR1 &= ~WAKE_LINES;
    EXTI->FTSR1 &= ~WAKE_LINES;
    EXTI->FPR1 = WAKE_LINES;
    EXTI->RPR1 = WAKE_LINES;
  }
  for (uint32_t i = 0; i < 4u; i++) {
    NVIC_ClearPendingIRQ(wake_irq[i]);
    if (on) NVIC_EnableIRQ(wake_irq[i]); else NVIC_DisableIRQ(wake_irq[i]);
  }
}

uint32_t power_stop_ms(uint32_t ms, bool console_rx, uint8_t *why)
{
  if (why != NULL) *why = POWER_WAKE_OTHER;
  if (ms < 10u || ms > 30000u) return 0u;
  if (!rtc_clock_wakeup_ms(ms)) return 0u;
  uint32_t t0 = rtc_clock_day_ms();

  for (uint32_t i = 0; i < 100000u && (USART2->ISR & USART_ISR_TC) == 0u; i++) { }   /* last console byte out */
  uint32_t hsi_before = RCC->CR1 & (RCC_CR1_HSISON | RCC_CR1_HSIDIV3ON);
  __disable_irq();                          /* a wake-up only ends the WFI: no handler runs at the Stop clock */
  uint32_t systick = SysTick->CTRL;
  SysTick->CTRL = systick & ~SysTick_CTRL_ENABLE_Msk;
  SCB->ICSR = SCB_ICSR_PENDSTCLR_Msk;
  NVIC_ClearPendingIRQ(RTC_IRQn);
  NVIC_EnableIRQ(RTC_IRQn);                 /* wake-up timer: direct EXTI line 17 */
  wake_lines(true, console_rx);

  RCC->CFGR1 |= RCC_CFGR1_STOPWUCK;         /* wake up on HSI at 144 MHz */
  PWR->PMCR &= ~PWR_PMCR_LPMS_Msk;          /* LPMS = 00: Stop 0 */
  SCB->SCR |= SCB_SCR_SLEEPDEEP_Msk;
  __DSB();
  __WFI();
  SCB->SCR &= ~SCB_SCR_SLEEPDEEP_Msk;
  uint32_t fpr = EXTI->FPR1 & WAKE_LINES;
  uint8_t w = (console_rx && (fpr & (1u << 3)) != 0u) ? POWER_WAKE_CONSOLE
            : fpr != 0u                                ? POWER_WAKE_BUTTON
            : (RTC->SR & RTC_SR_WUTF) != 0u   ? POWER_WAKE_TIMER : POWER_WAKE_OTHER;

  (void)mx_rcc_init();                      /* HSE, PSI 144 MHz, SYSCLK = PSIS again (USB, RNG, SAES, PKA need the HSE) */
  RCC->CR1 &= ~((RCC_CR1_HSISON | RCC_CR1_HSIDIV3ON) & ~hsi_before);   /* the wake-up clock is not needed now */

  wake_lines(false, console_rx);
  rtc_clock_wakeup_cancel();
  NVIC_DisableIRQ(RTC_IRQn);
  NVIC_ClearPendingIRQ(RTC_IRQn);
  uint32_t slept = (rtc_clock_day_ms() + 86400000u - t0) % 86400000u;
  uwTick += slept;                          /* the SysTick stood still */
  SysTick->VAL = 0u;
  SysTick->CTRL = systick | SysTick_CTRL_ENABLE_Msk;
  __enable_irq();
  if (why != NULL) *why = w;
  return slept;
}
