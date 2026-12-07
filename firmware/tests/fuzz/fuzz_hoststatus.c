/* Fuzz target for the host status message HOST_STATUS 0x29: the real link_vault_host_status()
 * text is cut out of app/link/link_vault.c by run.sh (the link harness stubs link_vault as a whole)
 * and compiled here with a small fake platform.
 *
 * Input: a script of steps [flags u8][dt u8][len u8][payload len bytes]: flags bit 0 = vault unlocked,
 * bit 1 = host info on, bit 2 = a vault exists while locked; dt = ms/100 that pass before the call.
 * Oracle: the screen is told (ui_host_status) only for a well-formed status (ver 1, len == 4 + 3n,
 * n <= 4, codes 1..5, cpu / ram 0..100 or 255) while a vault exists (locked: numbers only, code 0), host info on and >= 5 s after the
 * previous accepted one; it gets exactly cpu, ram and the last code (0 when n == 0); every other
 * request is refused with the matching status. Payloads are exact-size heap copies (ASan). */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LINK_OK          0u
#define LINK_ERR_DENIED  4u
#define LINK_ERR_VALUE   5u
#define LINK_ERR_BUSY    6u
#define LINK_ERR_LOCKED  8u
#define LINK_ERR_LENGTH  9u

static bool f_unlocked, f_info, f_present;
static uint32_t f_tick;
static int f_calls;
static uint8_t f_cpu, f_ram, f_code;

static bool unlocked(void) { return f_unlocked; }
static bool vault_present(void) { return f_present; }     /* a vault exists (locked or unlocked) */
static bool ui_host_info(void) { return f_info; }
static uint32_t HAL_GetTick(void) { return f_tick; }
static void ui_host_status(uint8_t cpu, uint8_t ram, uint8_t code) { f_calls++; f_cpu = cpu; f_ram = ram; f_code = code; }

#define HOST_STATUS_MIN_MS 5000u
#define HOST_CODE_MAX      5u
#include "hoststatus_extract.inc"         /* uint8_t link_vault_host_status(const uint8_t *p, uint16_t len) */

#define ORACLE(c, msg) do { if (!(c)) { fprintf(stderr, "ORACLE: %s\n", msg); abort(); } } while (0)

static unsigned long st_ok, st_refused, st_locked;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  size_t i = 0;
  bool seen = false;            /* model of the function's static state: only valid inside one input... */
  uint32_t last = 0;
  static bool first_input = true;
  /* ...so every input starts far in the future of the previous one: the rate limit has expired */
  f_tick += 1000000u;
  if (!first_input) { seen = true; last = f_tick - 1000000u; }
  first_input = false;
  while (i + 3u <= size) {
    uint8_t flags = data[i], dt = data[i + 1], len = data[i + 2];
    i += 3u;
    uint8_t *p;
    if (len & 0x80u) {                            /* structured: a well-formed status, sometimes one byte off */
      uint8_t g[16];
      for (int k = 0; k < 16; k++) g[k] = i < size ? data[i++] : 0u;
      uint8_t n = g[0] % 5u;
      len = (uint8_t)(4u + 3u * n);
      p = malloc(len);
      p[0] = 1; p[1] = g[1] % 102u; p[2] = g[2] % 102u; p[3] = n;
      if (p[1] == 101u) p[1] = 255u;
      if (p[2] == 101u) p[2] = 255u;
      for (uint8_t k = 0; k < n; k++) { p[4u + 3u * k] = (uint8_t)(1u + g[3 + k] % 5u); p[5u + 3u * k] = g[7 + k]; p[6u + 3u * k] = g[11 + k]; }
      if ((len & 0x40u) == 0u && (g[15] & 3u) == 0u) p[g[15] % len] = g[14];   /* mutate one byte */
    } else {
      if (len > size - i) len = (uint8_t)(size - i);
      p = malloc(len ? len : 1u);
      memcpy(p, data + i, len);
      i += len;
    }
    f_unlocked = flags & 1u;
    f_info = (flags & 2u) != 0u;
    f_present = f_unlocked || (flags & 4u) != 0u;         /* unlocked implies a vault; locked: maybe none */
    f_tick += (uint32_t)dt * 100u;
    int calls = f_calls;
    uint8_t st = link_vault_host_status(p, len);

    bool form = len >= 4u && len == 4u + 3u * p[3] && p[0] == 1u && p[3] <= 4u &&
                (p[1] <= 100u || p[1] == 255u) && (p[2] <= 100u || p[2] == 255u);
    uint8_t code = 0;
    for (uint8_t k = 0; form && k < p[3]; k++) {
      uint8_t c = p[4u + 3u * k];
      if (c < 1u || c > 5u) form = false;
      code = c;
    }
    bool rate_ok = !seen || (f_tick - last) >= 5000u;
    bool accept = form && f_present && f_info && rate_ok;   /* also while locked (numbers only) */
    if (accept) {
      ORACLE(st == LINK_OK, "well-formed status refused");
      ORACLE(f_calls == calls + 1, "accepted status not shown once");
      ORACLE(f_cpu == p[1] && f_ram == p[2], "screen got other numbers than sent");
      if (f_unlocked) ORACLE(f_code == code, "screen got another code than sent");
      else ORACLE(f_code == 0u, "a notification code reached the screen while locked");
      if (!f_unlocked) st_locked++;
      seen = true;
      last = f_tick;
      st_ok++;
    } else {
      ORACLE(st != LINK_OK, "malformed / locked / off / too early status accepted");
      ORACLE(f_calls == calls, "refused status reached the screen");
      if (!form) ORACLE(st == LINK_ERR_LENGTH || st == LINK_ERR_VALUE, "malformed status: wrong refusal");
      else if (!f_present) ORACLE(st == LINK_ERR_LOCKED, "no vault: wrong refusal");
      else if (!f_info) ORACLE(st == LINK_ERR_DENIED, "host info off: wrong refusal");
      else ORACLE(st == LINK_ERR_BUSY, "too early: wrong refusal");
      st_refused++;
    }
    free(p);
  }
  return 0;
}

void fuzz_report(void)
{
  printf("fuzz_hoststatus: %lu accepted (%lu of them while locked, numbers only), %lu refused\n", st_ok, st_locked,
         st_refused);
}
