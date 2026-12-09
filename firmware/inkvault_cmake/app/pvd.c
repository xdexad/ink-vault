/* See pvd.h. */
#include "pvd.h"

#include "main.h"

#define PVD_EXTI_LINE  (1u << 16)     /* RM0522 table 103: EXTI line 16 = PVD output */

static volatile uint32_t pending;
static volatile uint32_t events;
static volatile uint32_t last_ms;
static bool on;

void pvd_init(void)
{
  PWR->VMCR |= PWR_VMCR_PVDE;
  /* Rising edge of the PVD output = VDD falls below the threshold (RM0522 8.6.2). */
  EXTI->RTSR1 |= PVD_EXTI_LINE;
  EXTI->FTSR1 &= ~PVD_EXTI_LINE;
  EXTI->RPR1 = PVD_EXTI_LINE;           /* write 1 to clear */
  EXTI->FPR1 = PVD_EXTI_LINE;
  EXTI->IMR1 |= PVD_EXTI_LINE;
  NVIC_ClearPendingIRQ(PWR_PVD_IRQn);
  NVIC_SetPriority(PWR_PVD_IRQn, 1);   /* above USART2 (5): the event is recorded at once */
  NVIC_EnableIRQ(PWR_PVD_IRQn);
  on = true;
  if (pvd_low()) {                      /* started on a weak supply: lock state is the default anyway */
    events++;
    last_ms = HAL_GetTick();
  }
}

void PWR_PVD_IRQHandler(void)
{
  uint32_t rp = EXTI->RPR1 & PVD_EXTI_LINE;
  EXTI->RPR1 = PVD_EXTI_LINE;
  EXTI->FPR1 = PVD_EXTI_LINE;
  if (rp != 0u) {
    pending = 1u;
    events++;
    last_ms = HAL_GetTick();
  }
}

bool pvd_poll(void)
{
  if (pending == 0u) return false;
  pending = 0u;
  return true;
}

bool pvd_low(void)
{
  return (PWR->VMSR & PWR_VMSR_PVDO) != 0u;
}

bool pvd_enabled(void)
{
  return on;
}

uint32_t pvd_events(void)
{
  return events;
}

uint32_t pvd_last_ms(void)
{
  return last_ms;
}

void pvd_simulate(void)
{
  EXTI->SWIER1 = PVD_EXTI_LINE;         /* sets the rising pending bit and raises the interrupt */
}
