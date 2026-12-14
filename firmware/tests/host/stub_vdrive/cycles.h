/* Host-test stand-in: a cycle counter the test advances (vault drive scan slices). */
#ifndef CYCLES_H
#define CYCLES_H
#include <stdint.h>
uint32_t cycles_now(void);
#endif
