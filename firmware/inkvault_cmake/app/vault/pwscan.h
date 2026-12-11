/* Password check, application side: runs pwcheck_entry() over the vault,
 * groups equal passwords (keyed tags, confirmed with pwcheck_same()) and lists
 * the entries to look at: reused passwords first, by group, then weak ones, then
 * old ones (set over a year ago).
 * Used by the menu screen "password check" and the console (`vault check`).
 * No password ever reaches this code. */
#ifndef PWSCAN_H
#define PWSCAN_H

#include <stdbool.h>
#include <stdint.h>

#define PWSCAN_ROWS 96u

typedef struct {
  uint16_t id;
  uint8_t group;     /* 1.. = same password as the other rows of this group; 0 = not reused */
  uint8_t flags;     /* PWCHECK_* (pwcheck.h) */
} pwscan_row_t;

typedef struct {
  uint16_t checked;  /* entries with a password */
  uint16_t reused;   /* entries whose password another entry has too */
  uint16_t groups;
  uint16_t weak;
  uint16_t old;      /* passwords set over a year ago (counted like weak; a row only if neither reused nor weak) */
  uint16_t n;        /* rows (at most PWSCAN_ROWS; more entries are counted, not listed) */
  pwscan_row_t row[PWSCAN_ROWS];
} pwscan_t;

/* false: the vault is locked. */
bool pwscan_run(pwscan_t *r);
/* "short, common" style words for the flags (weak reasons only). */
void pwscan_reasons(uint8_t flags, char *out, uint32_t size);

#endif /* PWSCAN_H */
