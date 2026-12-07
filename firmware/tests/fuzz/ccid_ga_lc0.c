/* Regression: GENERAL AUTHENTICATE with no data once read uninitialised locals in cmd_general_auth.
 * Spray the stack with a pattern that makes t == 0x7C and dl large, then call piv_apdu at the same depth. */
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include "piv.h"
#include "ccid_fake_port.h"
__attribute__((noinline)) static void spray(void)
{
  volatile uint16_t w[4096];
  for (int i = 0; i < 4096; i++) w[i] = 0x007C;
}
__attribute__((noinline)) static uint16_t call(const uint8_t *a, uint16_t n)
{
  uint8_t r[PIV_RSP_MAX]; uint16_t rl = 0;
  piv_apdu(a, n, r, &rl);
  return rl >= 2 ? (uint16_t)(r[rl - 2] << 8 | r[rl - 1]) : 0;
}
int main(void)
{
  present = true;
  piv_reset();
  static const uint8_t ga[] = { 0x00, 0x87, 0x11, 0x9A };
  spray();
  uint16_t sw = call(ga, sizeof(ga));
  printf("GENERAL AUTHENTICATE without data -> SW %04X (expected 6A80)\n", sw);
  return sw == 0x6A80 ? 0 : 1;
}
