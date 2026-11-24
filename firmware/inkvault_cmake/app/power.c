/* Standby entry / wake-up handling (RM0522 §8.7.7, §8.10). */
#include "power.h"

#include "main.h"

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
