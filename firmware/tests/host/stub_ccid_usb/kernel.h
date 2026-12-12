/* Host stand-in for app/kernel.h: no privilege split on the PC. */
#ifndef KERNEL_H
#define KERNEL_H
#include <stdbool.h>
static inline bool kernel_serving(const void *fn)
{
  (void)fn;
  return false;
}
#endif
