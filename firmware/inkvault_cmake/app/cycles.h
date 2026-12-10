/* CPU-cycle time stamps for timing measurements, readable without privileges:
 * TIM2 free-running at the timer clock, which equals SYSCLK (all bus
 * prescalers are 1, generated/hal/mx_rcc.c). The DWT cycle counter sits in
 * the system control space, which unprivileged code cannot read. Started by
 * kernel_init(). */
#ifndef CYCLES_H
#define CYCLES_H

#include <stdint.h>

#include "main.h"

static inline uint32_t cycles_now(void)
{
  return TIM2->CNT;
}

#endif /* CYCLES_H */
