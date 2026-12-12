/* test_floor.c: the floor page lives in a buffer mapped below 4 GB */
#include <stdint.h>
extern uint32_t floor_base;
#define IV_FLOOR_ADDR floor_base
