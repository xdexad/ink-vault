/* Kernel I/O, see kio.h. Kernel object without state. */
#include "kio.h"

#include "main.h"

uint32_t kio_buttons(void)
{
  uint32_t a = GPIOA->IDR, b = GPIOB->IDR, h = GPIOH->IDR, m = 0;
  if ((h & (1u << 5)) == 0u) m |= 1u;
  if ((a & (1u << 4)) == 0u) m |= 2u;
  if ((b & (1u << 3)) == 0u) m |= 4u;
  if ((a & (1u << 0)) == 0u) m |= 8u;
  return m;
}

void kio_led(uint32_t id, bool on)
{
  if (id > 1u) return;
  uint32_t pin = 1u << (id + 1u);                    /* PG1, PG2; low = on */
  GPIOG->BSRR = on ? (pin << 16) : pin;
}
