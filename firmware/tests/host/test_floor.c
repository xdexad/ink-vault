/* Host test of the bootloader's version floor (firmware/bootloader/boot_floor.c).
 *
 * The floor page is an 8 KB buffer mapped below 4 GB (MAP_32BIT), so the bootloader's 32-bit flash addresses work
 * unchanged; bf_program / bf_erase model NOR flash: programming only clears bits, a quadword is written once. */
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>

#include "boot.h"

uint32_t floor_base;
volatile uint32_t boot_ecc_page;
static bool dev_build;
static int programs, erases;
static bool fail_program;

bool boot_is_dev(void) { return dev_build; }

bool bf_erase(uint32_t addr)
{
  if (addr != floor_base) return false;
  memset((void *)(uintptr_t)addr, 0xFF, IV_PAGE_SIZE);
  erases++;
  return true;
}

bool bf_program(uint32_t addr, const void *data, size_t len)
{
  if (addr < floor_base || addr + len > floor_base + IV_PAGE_SIZE || addr % 16u || len % 16u) return false;
  uint8_t *dst = (uint8_t *)(uintptr_t)addr;
  for (size_t i = 0; i < len; i++) {
    if (dst[i] != 0xFFu) return false;               /* a quadword is programmed once */
  }
  if (fail_program) return false;
  for (size_t i = 0; i < len; i++) dst[i] &= ((const uint8_t *)data)[i];
  programs++;
  return true;
}

static int failures, checks;
#define CHECK(c) do { checks++; if (!(c)) { failures++; printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #c); } } while (0)

#define V(a, b, c) ((uint32_t)(a) << 24 | (uint32_t)(b) << 16 | (uint32_t)(c) << 8)

static uint32_t *page(void) { return (uint32_t *)(uintptr_t)floor_base; }

int main(void)
{
  /* The code under test keeps flash addresses in 32 bits: the page must sit below 4 GB. MAP_32BIT exists on
   * x86-64 only; elsewhere (the ARM64 development host) ask for a low address. */
#ifdef MAP_32BIT
  void *p = mmap(NULL, IV_PAGE_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT, -1, 0);
#else
  void *p = MAP_FAILED;
  for (uintptr_t a = 0x10000000u; p == MAP_FAILED && a < 0xF0000000u; a += 0x10000000u) {
    p = mmap((void *)a, IV_PAGE_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
  }
#endif
  if (p == MAP_FAILED || (uintptr_t)p > 0xFFFFFFFFu - IV_PAGE_SIZE) { perror("mmap below 4 GB"); return 1; }
  floor_base = (uint32_t)(uintptr_t)p;
  memset(p, 0xFF, IV_PAGE_SIZE);

  CHECK(floor_get() == 0u);                                   /* erased page: no floor */
  CHECK(floor_raise(V(1, 3, 0)) && floor_get() == V(1, 3, 0));
  CHECK(page()[0] == IV_FLOOR_MAGIC && page()[1] == V(1, 3, 0) && page()[2] == ~V(1, 3, 0));
  CHECK(programs == 1);
  CHECK(floor_raise(V(1, 2, 0)) && floor_raise(V(1, 3, 0)) && programs == 1);   /* lower / equal: nothing */
  CHECK(floor_raise(V(1, 4, 0)) && floor_get() == V(1, 4, 0) && programs == 2);

  /* damaged records count for nothing: bad inverse, bad magic, the erased value */
  uint32_t bad1[4] = { IV_FLOOR_MAGIC, V(9, 0, 0), 0u, 0u };
  uint32_t bad2[4] = { 0x12345678u, V(9, 0, 0), ~V(9, 0, 0), 0u };
  CHECK(bf_program(floor_base + 32u, bad1, 16) && bf_program(floor_base + 48u, bad2, 16));
  CHECK(floor_get() == V(1, 4, 0));

  /* the page fills up: the next raise erases it and writes the new floor at once */
  uint32_t v = V(1, 4, 0);
  while (programs < (int)(IV_PAGE_SIZE / 16u)) {
    v += 0x100u;
    CHECK(floor_raise(v));
  }
  CHECK(erases == 0 && floor_get() == v);
  CHECK(floor_raise(v + 0x100u) && erases == 1 && floor_get() == v + 0x100u);
  CHECK(page()[1] == v + 0x100u && page()[4] == 0xFFFFFFFFu);  /* one record after the erase */

  /* a write that fails leaves the old floor */
  fail_program = true;
  CHECK(!floor_raise(V(7, 0, 0)) && floor_get() == v + 0x100u && erases == 1);   /* never erased for a failed write */
  fail_program = false;

  /* the development bootloader neither records nor raises */
  dev_build = true;
  int before = programs;
  CHECK(floor_raise(V(8, 0, 0)) && programs == before && floor_get() == v + 0x100u);

  CHECK(boot_ecc_page == 0u);                                 /* the ECC guard is never left set */
  printf("test_floor: %s (%d checks, %d failures)\n", failures ? "FAILED" : "OK", checks, failures);
  return failures ? 1 : 0;
}
