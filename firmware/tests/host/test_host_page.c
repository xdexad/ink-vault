/* HOST_PAGE parser (app/link/host_page.c): every malformed request is refused, nothing is read past the end. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "host_page.h"

static int failures;
#define CHECK(c)                                                         \
  do {                                                                   \
    if (!(c)) {                                                          \
      printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c);                \
      failures++;                                                        \
    }                                                                    \
  } while (0)

static uint16_t build(uint8_t *b, uint8_t flags, uint8_t n, const char *note)
{
  uint16_t i = 0;
  b[i++] = 1;
  b[i++] = flags;
  b[i++] = n;
  for (uint8_t g = 0; g < n; g++) {
    b[i++] = (uint8_t)(g * 20u);
    b[i++] = 3;
    memcpy(&b[i], "cpu", 3);
    i += 3;
    b[i++] = 3;
    memcpy(&b[i], "17%", 3);
    i += 3;
  }
  if (note) {
    b[i++] = (uint8_t)strlen(note);
    memcpy(&b[i], note, strlen(note));
    i = (uint16_t)(i + strlen(note));
  }
  return i;
}

int main(void)
{
  static uint8_t b[512];
  host_page_t pg;

  uint16_t n = build(b, HOST_PAGE_F_NOTE, 2, "build done");
  CHECK(host_page_parse(b, n, &pg) == HOST_PAGE_OK);
  CHECK(pg.n == 2 && pg.g[1].pct == 20 && strcmp(pg.g[0].label, "cpu") == 0 && strcmp(pg.g[1].text, "17%") == 0);
  CHECK(pg.flags == HOST_PAGE_F_NOTE && strcmp(pg.note, "build done") == 0);

  /* every shorter length is refused, never read past it */
  for (uint16_t k = 0; k < n; k++) {
    uint8_t *cut = malloc(k ? k : 1u);
    memcpy(cut, b, k);
    CHECK(host_page_parse(cut, k, &pg) != HOST_PAGE_OK);
    free(cut);
  }
  b[n] = 0;
  CHECK(host_page_parse(b, (uint16_t)(n + 1u), &pg) == HOST_PAGE_ERR_LENGTH);   /* trailing byte */

  n = build(b, 0, 0, NULL);
  CHECK(host_page_parse(b, n, &pg) == HOST_PAGE_OK && pg.n == 0 && pg.note[0] == '\0');
  n = build(b, HOST_PAGE_F_CLEAR, 1, NULL);
  CHECK(host_page_parse(b, n, &pg) == HOST_PAGE_OK && pg.flags == HOST_PAGE_F_CLEAR);
  n = build(b, HOST_PAGE_F_CLEAR | HOST_PAGE_F_NOTE, 0, "x");
  CHECK(host_page_parse(b, n, &pg) == HOST_PAGE_ERR_VALUE);                 /* never both */
  n = build(b, 0x04, 0, NULL);
  CHECK(host_page_parse(b, n, &pg) == HOST_PAGE_ERR_VALUE);                 /* unknown flag */
  n = build(b, 0, HOST_PAGE_GAUGES + 1u, NULL);
  CHECK(host_page_parse(b, n, &pg) == HOST_PAGE_ERR_VALUE);                 /* too many gauges */
  n = build(b, 0, HOST_PAGE_GAUGES, NULL);
  CHECK(host_page_parse(b, n, &pg) == HOST_PAGE_OK && pg.n == HOST_PAGE_GAUGES);
  n = build(b, 0, 1, NULL);
  b[0] = 2;
  CHECK(host_page_parse(b, n, &pg) == HOST_PAGE_ERR_VALUE);                 /* version */
  n = build(b, 0, 1, NULL);
  b[3] = 101;
  CHECK(host_page_parse(b, n, &pg) == HOST_PAGE_ERR_VALUE);                 /* percent */
  b[3] = HOST_PAGE_NO_BAR;
  CHECK(host_page_parse(b, n, &pg) == HOST_PAGE_OK && pg.g[0].pct == HOST_PAGE_NO_BAR);
  b[5] = '\n';
  CHECK(host_page_parse(b, n, &pg) == HOST_PAGE_ERR_VALUE);                 /* control character */
  b[5] = 0xC3;
  CHECK(host_page_parse(b, n, &pg) == HOST_PAGE_ERR_VALUE);                 /* not ASCII */
  n = build(b, 0, 1, NULL);
  b[4] = 0;
  CHECK(host_page_parse(b, n, &pg) != HOST_PAGE_OK);                        /* empty label */
  b[4] = HOST_PAGE_LABEL + 1u;
  CHECK(host_page_parse(b, n, &pg) != HOST_PAGE_OK);                        /* long label */

  /* note limits */
  char note[HOST_PAGE_NOTE + 2u];
  memset(note, 'a', sizeof(note));
  note[HOST_PAGE_NOTE] = '\0';
  n = build(b, HOST_PAGE_F_NOTE, 0, note);
  CHECK(host_page_parse(b, n, &pg) == HOST_PAGE_OK && strlen(pg.note) == HOST_PAGE_NOTE);
  note[HOST_PAGE_NOTE] = 'a';
  note[HOST_PAGE_NOTE + 1u] = '\0';
  n = build(b, HOST_PAGE_F_NOTE, 0, note);
  CHECK(host_page_parse(b, n, &pg) == HOST_PAGE_ERR_VALUE);
  n = build(b, HOST_PAGE_F_NOTE, 0, "");
  CHECK(host_page_parse(b, n, &pg) == HOST_PAGE_ERR_VALUE);                 /* empty note: use CLEAR */

  /* random bytes never crash and every accepted page is printable and terminated */
  srand(1);
  for (int t = 0; t < 200000; t++) {
    uint16_t len = (uint16_t)(rand() % 200);
    for (uint16_t k = 0; k < len; k++) b[k] = (uint8_t)rand();
    if (len > 0) b[0] = 1;
    if (len > 1) b[1] &= 3u;
    if (len > 2) b[2] &= 7u;
    if (host_page_parse(b, len, &pg) == HOST_PAGE_OK) {
      CHECK(pg.n <= HOST_PAGE_GAUGES && strlen(pg.note) <= HOST_PAGE_NOTE);
      for (uint8_t g = 0; g < pg.n; g++) CHECK(strlen(pg.g[g].label) >= 1u && strlen(pg.g[g].label) <= HOST_PAGE_LABEL);
    }
  }

  printf(failures ? "host_page: FAILED (%d failures)\n" : "host_page: OK (%d failures)\n", failures);
  return failures ? 1 : 0;
}
