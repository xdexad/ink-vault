/* Fuzz stub of crypto/devproof.h: a fixed answer (no PKA, no DHUK). */
#ifndef DEVPROOF_H
#define DEVPROOF_H

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#define DEVPROOF_CHALLENGE  32u
#define DEVPROOF_PUB        65u
#define DEVPROOF_ANSWER     (DEVPROOF_PUB + 64u)

static inline bool devproof_answer(const uint8_t challenge[DEVPROOF_CHALLENGE], uint8_t answer[DEVPROOF_ANSWER])
{
  memset(answer, 0x5A, DEVPROOF_ANSWER);
  answer[0] = 0x04u;
  memcpy(answer + DEVPROOF_PUB, challenge, DEVPROOF_CHALLENGE);   /* reads all 32 bytes of the challenge */
  return true;
}

#endif
