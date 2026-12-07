/* Host-test stand-in for the firmware main.h (RAM disk test): only the unique-id base. */
#ifndef MAIN_H
#define MAIN_H
#include <stdint.h>
extern uint32_t test_uid[3];
#define UID_BASE ((uintptr_t)test_uid)
#endif
