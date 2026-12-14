/* Host-test stand-in for the firmware main.h (vault drive test): unique-id base, clock, tick. */
#ifndef MAIN_H
#define MAIN_H
#include <stdint.h>
extern uint32_t test_uid[3];
#define UID_BASE ((uintptr_t)test_uid)
extern uint32_t SystemCoreClock;
uint32_t HAL_GetTick(void);
#endif
