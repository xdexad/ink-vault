/* HOST_PAGE (link protocol v9): a paired computer's status page for the idle screen, with its own words.
 *
 * Request: ver u8 = 1, flags u8 (bit 0 a note follows and replaces the shown one, bit 1 clear the note; never
 * both), n u8 (0..HOST_PAGE_GAUGES), n x { pct u8 (0..100, 255 = no bar), llen u8 (1..8), label, tlen u8 (0..8),
 * text }, then with bit 0: nlen u8 (1..HOST_PAGE_NOTE), note. Text is printable ASCII (0x20..0x7E) only.
 * Accepted only inside SECURE, while the vault is unlocked and both "host info" and "computer text" are on
 * (link_vault.c). Pure parser: no hardware, tested on the host. */
#ifndef HOST_PAGE_H
#define HOST_PAGE_H

#include <stdbool.h>
#include <stdint.h>

#define HOST_PAGE_VERSION  1u
#define HOST_PAGE_GAUGES   6u
#define HOST_PAGE_LABEL    8u
#define HOST_PAGE_TEXT     8u
#define HOST_PAGE_NOTE     96u
#define HOST_PAGE_NO_BAR   255u

#define HOST_PAGE_F_NOTE   0x01u
#define HOST_PAGE_F_CLEAR  0x02u

typedef struct {
  uint8_t pct;                          /* 0..100, HOST_PAGE_NO_BAR */
  char label[HOST_PAGE_LABEL + 1u];
  char text[HOST_PAGE_TEXT + 1u];
} host_gauge_t;

typedef struct {
  uint8_t n;
  host_gauge_t g[HOST_PAGE_GAUGES];
  uint8_t flags;                        /* HOST_PAGE_F_* of the request */
  char note[HOST_PAGE_NOTE + 1u];       /* with HOST_PAGE_F_NOTE */
} host_page_t;

typedef enum { HOST_PAGE_OK = 0, HOST_PAGE_ERR_LENGTH, HOST_PAGE_ERR_VALUE } host_page_result_t;

/* Checks every byte; *out is only meaningful on HOST_PAGE_OK. */
host_page_result_t host_page_parse(const uint8_t *p, uint16_t len, host_page_t *out);

#endif /* HOST_PAGE_H */
