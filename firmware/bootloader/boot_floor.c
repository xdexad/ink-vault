/* Version floor of a release bootloader (anti-rollback).
 *
 * The manifest of the installed firmware is erased first thing during an update, so "not older than the
 * installed firmware" alone would let an update that was cut off on purpose be followed by an older signed
 * release. The floor lives in the last bootloader page (0x08006000), which an update never erases: 16-byte
 * records { "FLR1", version, ~version, 0 }, appended; the floor is the highest valid one. When the page is full it
 * is erased and the floor written again at once (power lost in between: the floor falls back to the installed
 * firmware, as before).
 *
 * Only the ST-LINK or ST's ROM bootloader (physical access) can lower it. The development bootloader neither
 * records nor enforces a floor. */
#include "boot.h"

#include "boot_image.h"

#define REC_WORDS 4u
#define RECS      (IV_PAGE_SIZE / (REC_WORDS * 4u))

static const volatile uint32_t *rec(uint32_t i)
{
  return (const volatile uint32_t *)(uintptr_t)(IV_FLOOR_ADDR + i * REC_WORDS * 4u);
}

static bool rec_free(uint32_t i)
{
  const volatile uint32_t *r = rec(i);
  return r[0] == 0xFFFFFFFFu && r[1] == 0xFFFFFFFFu && r[2] == 0xFFFFFFFFu && r[3] == 0xFFFFFFFFu;
}

uint32_t floor_get(void)
{
  uint32_t guard = boot_ecc_page;
  boot_ecc_page = IV_FLOOR_ADDR;
  uint32_t best = 0;
  for (uint32_t i = 0; i < RECS; i++) {
    const volatile uint32_t *r = rec(i);
    if (r[0] == IV_FLOOR_MAGIC && r[1] == ~r[2] && r[1] > best && r[1] != 0xFFFFFFFFu) best = r[1];
  }
  boot_ecc_page = guard;
  return best;
}

/* 1 = written, 0 = the write failed, -1 = no free record (page full) */
static int append(uint32_t version)
{
  uint32_t w[REC_WORDS] = { IV_FLOOR_MAGIC, version, ~version, 0u };
  for (uint32_t i = 0; i < RECS; i++) {
    if (rec_free(i)) return bf_program(IV_FLOOR_ADDR + i * REC_WORDS * 4u, w, sizeof(w)) ? 1 : 0;
  }
  return -1;
}

bool floor_raise(uint32_t version)
{
  if (boot_is_dev()) return true;
  boot_ecc_page = IV_FLOOR_ADDR;            /* an unreadable record: the page is erased (no floor recorded) */
  uint32_t f = floor_get();
  int r = version <= f ? 1 : append(version);
  if (r < 0 && bf_erase(IV_FLOOR_ADDR)) r = append(version);   /* full: start the page again with the new floor */
  boot_ecc_page = 0u;
  return r > 0;                             /* a failed write never erases the page: the old floor stays */
}
