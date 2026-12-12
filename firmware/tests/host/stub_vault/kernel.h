/* Host stand-in for app/kernel.h: no privilege split on the PC. */
#ifndef KERNEL_H
#define KERNEL_H
#include <stdbool.h>
/* A test sets it to run kernel functions as if the application had called them. */
__attribute__((weak)) bool kernel_stub_serving;
static inline bool kernel_serving(const void *fn)
{
  (void)fn;
  return kernel_stub_serving;
}
#endif
