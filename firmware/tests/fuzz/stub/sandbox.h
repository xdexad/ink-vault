/* Host stand-in for app/sandbox.h: the fuzzer runs the "sandboxed" function directly. */
#ifndef SANDBOX_H
#define SANDBOX_H

#include <stdint.h>

#define SANDBOX_SIZE       4096u
#define SANDBOX_STACK      1024u
#define SANDBOX_DATA_SIZE  (SANDBOX_SIZE - SANDBOX_STACK)

typedef uint32_t (*sandbox_fn_t)(void *arg);

static inline void *sandbox_data(void)
{
  static uint8_t data[SANDBOX_DATA_SIZE] __attribute__((aligned(8)));
  return data;
}

static inline uint32_t sandbox_call(sandbox_fn_t fn, void *arg)
{
  return fn(arg);
}

#endif
