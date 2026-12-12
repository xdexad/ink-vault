/* Host tests for the device fingerprint code and picture (app/ui/fp_art.c). */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "fp_art.h"

static int failures;
#define CHECK(c)                                                         \
  do {                                                                   \
    if (!(c)) {                                                          \
      printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c);                \
      failures++;                                                        \
    }                                                                    \
  } while (0)

static void bytes_of(uint64_t v, uint8_t fp[FP_ART_LEN])
{
  for (int i = FP_ART_LEN - 1; i >= 0; i--) {
    fp[i] = (uint8_t)v;
    v >>= 8;
  }
}

static uint64_t xorshift(uint64_t *s)
{
  *s ^= *s << 13;
  *s ^= *s >> 7;
  *s ^= *s << 17;
  return *s;
}

static void test_code(void)
{
  char c[FP_CODE_SIZE];
  uint8_t fp[FP_ART_LEN];

  bytes_of(0, fp);
  fp_code(fp, c);
  CHECK(strcmp(c, "0000-0000") == 0);
  bytes_of(0xFFFFFFFFFFull, fp);
  fp_code(fp, c);
  CHECK(strcmp(c, "ZZZZ-ZZZZ") == 0);
  /* the 40 bits are eight 5-bit digits, most significant first */
  uint64_t v = 0;
  for (unsigned d = 0; d < 8u; d++) v = (v << 5) | (d * 4u + 1u);   /* 1 5 9 13 17 21 25 29 */
  bytes_of(v, fp);
  fp_code(fp, c);
  CHECK(strcmp(c, "159D-HNSX") == 0);
  bytes_of(0x0123456789ull, fp);
  fp_code(fp, c);
  CHECK(strcmp(c, "04HM-ASW9") == 0);

  /* format and alphabet on random values; distinct values give distinct codes */
  uint64_t s = 0x9E3779B97F4A7C15ull;
  for (int i = 0; i < 20000; i++) {
    uint64_t a = xorshift(&s) & 0xFFFFFFFFFFull;
    uint64_t b = a ^ (1ull << (i % 40));
    char ca[FP_CODE_SIZE], cb[FP_CODE_SIZE];
    bytes_of(a, fp);
    fp_code(fp, ca);
    bytes_of(b, fp);
    fp_code(fp, cb);
    CHECK(strlen(ca) == 9u && ca[4] == '-');
    CHECK(strcmp(ca, cb) != 0);
    for (int k = 0; k < 9; k++) {
      if (k == 4) continue;
      char ch = ca[k];
      CHECK((ch >= '0' && ch <= '9') || (ch >= 'A' && ch <= 'Z'));
      CHECK(ch != 'I' && ch != 'L' && ch != 'O' && ch != 'U');
    }
    if (failures > 10) return;
  }
}

static unsigned count(uint32_t x)
{
  unsigned n = 0;
  for (; x; x &= x - 1u) n++;
  return n;
}

static void test_pattern(void)
{
  uint8_t fp[FP_ART_LEN];
  /* every 15-bit fold value is reachable from the low 15 bits alone (v >> 15 and v >> 30 are 0) */
  unsigned seen[16] = { 0 };
  for (uint32_t f = 0; f < 0x8000u; f++) {
    bytes_of(f, fp);
    uint32_t p = fp_pattern(fp);
    CHECK((p >> 25) == 0u);                                 /* 5 x 5 cells only */
    unsigned free_cells = 0;
    for (int r = 0; r < FP_GRID; r++) {
      for (int c = 0; c < FP_GRID; c++) CHECK(fp_cell(p, r, c) == fp_cell(p, r, FP_GRID - 1 - c));
      for (int c = 0; c < 3; c++) free_cells += fp_cell(p, r, c);
    }
    CHECK(free_cells >= 4u && free_cells <= 11u);           /* never (nearly) empty or full */
    CHECK(count(p) == 2u * free_cells - count(p & 0x421084u));   /* the middle column counts once */
    seen[free_cells]++;
    /* fold values that need no fix are drawn as they are */
    unsigned n = count(f);
    if (n >= 4u && n <= 11u) {
      for (int r = 0; r < FP_GRID; r++)
        for (int c = 0; c < 3; c++) CHECK(fp_cell(p, r, c) == ((f >> (r * 3 + c)) & 1u));
    }
    if (failures > 10) return;
  }
  CHECK(seen[0] == 0u && seen[15] == 0u);
  /* one bit flipped anywhere in the 40 flips exactly one fold bit, so the picture always changes */
  uint64_t s = 0x243F6A8885A308D3ull;
  unsigned changed = 0, total = 0;
  for (int i = 0; i < 4000; i++) {
    uint64_t a = xorshift(&s) & 0xFFFFFFFFFFull;
    bytes_of(a, fp);
    uint32_t pa = fp_pattern(fp);
    bytes_of(a ^ (1ull << (i % 40)), fp);
    changed += pa != fp_pattern(fp);
    total++;
  }
  CHECK(changed == total);
  printf("test_fp_art: patterns by filled free cells:");
  for (int k = 4; k <= 11; k++) printf(" %d:%u", k, seen[k]);
  printf("\n");
}

int main(void)
{
  test_code();
  test_pattern();
  if (failures) {
    printf("test_fp_art: %d failure(s)\n", failures);
    return 1;
  }
  printf("test_fp_art: ok\n");
  return 0;
}
