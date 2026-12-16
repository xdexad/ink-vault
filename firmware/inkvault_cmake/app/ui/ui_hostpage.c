/* The computer's status page on the idle screen (HOST_PAGE, link/host_page.h): gauges with a label, a bar and a
 * short text, and one note that pages through when it is longer than the box. Everything inside the inverted
 * "FROM COMPUTER" frame is the computer's own words: the frame keeps it apart from the device's screens, and the
 * page is shown only on the idle screen of an unlocked vault, with "host info" and "computer text" on (the second
 * needs the owner's hold to switch on). Locking drops the page. */
#include <stdio.h>
#include <string.h>

#include "display.h"
#include "host_page.h"
#include "main.h"
#include "ui.h"
#include "ui_internal.h"
#include "vault.h"

#define PAGE_STALE_MS   120000u   /* no page for this long: the normal idle screen again */
#define PAGE_REDRAW_MS  10000u    /* changed gauges: at most one redraw per 10 s */
#define NOTE_REDRAW_MS  3000u     /* a new note: shown at once, but at most one redraw per 3 s */
#define NOTE_FLIP_MS    6000u     /* a long note turns its page every 6 s */
#define NOTE_LINES_MAX  8u
#define LINE_H          13

static struct {
  bool have;
  host_page_t pg;
  uint32_t t_ms;                  /* last page */
  uint32_t drawn_ms;
  bool drawn_active;
  bool pending;                   /* a redraw waits for the rate limit */
  bool pending_note;              /* ... for a new note (the shorter limit) */
  uint8_t note_page;
  uint32_t flip_ms;
  uint8_t note_pages;             /* pages of the last drawn note (1 = fits) */
} hp;

bool ui_host_page_active(void)
{
  const settings_t *s = ui_settings();
  return hp.have && s->host_info && s->host_text && vault_state() == VAULT_UNLOCKED &&
         (HAL_GetTick() - hp.t_ms) <= PAGE_STALE_MS;
}

void ui_host_page_clear(void)
{
  memset(&hp, 0, sizeof(hp));
}

static bool gauges_moved(const host_page_t *a, const host_page_t *b)
{
  if (a->n != b->n) return true;
  for (uint8_t i = 0; i < a->n; i++) {
    int d = (int)a->g[i].pct - (int)b->g[i].pct;
    if (strcmp(a->g[i].label, b->g[i].label) != 0 || strcmp(a->g[i].text, b->g[i].text) != 0) return true;
    if ((a->g[i].pct == HOST_PAGE_NO_BAR) != (b->g[i].pct == HOST_PAGE_NO_BAR) || d >= 5 || d <= -5) return true;
  }
  return false;
}

/* link_vault.c checked it: SECURE, unlocked, both settings on, rate limit. Not activity (no auto-lock reset). */
void ui_host_page(const host_page_t *p)
{
  uint32_t now = HAL_GetTick();
  bool note_changed = false;
  bool moved = !hp.have || gauges_moved(&hp.pg, p);
  char note[HOST_PAGE_NOTE + 1u];
  memcpy(note, hp.pg.note, sizeof(note));
  if (p->flags & HOST_PAGE_F_NOTE) {
    note_changed = strcmp(note, p->note) != 0;
    memcpy(note, p->note, sizeof(note));
  } else if (p->flags & HOST_PAGE_F_CLEAR) {
    note_changed = note[0] != '\0';
    note[0] = '\0';
  }
  hp.pg = *p;
  memcpy(hp.pg.note, note, sizeof(note));
  hp.have = true;
  hp.t_ms = now;
  if (note_changed) {
    hp.note_page = 0;
    hp.flip_ms = now;
  }
  if (ui_current() != UI_IDLE) return;
  if (!hp.drawn_active || note_changed) hp.pending = hp.pending_note = true;
  else if (moved) hp.pending = true;              /* drawn once the 10 s since the last redraw are over */
}

/* Word wrap into lines of at most `cols` characters; returns the number of lines. */
static uint8_t wrap(const char *s, unsigned cols, char lines[NOTE_LINES_MAX * 2u][24])
{
  uint8_t n = 0;
  while (*s && n < NOTE_LINES_MAX * 2u) {
    while (*s == ' ') s++;
    if (!*s) break;
    size_t len = strlen(s), take = len;
    if (len > cols) {
      take = cols;
      while (take > 0u && s[take] != ' ') take--;
      if (take == 0u) take = cols;                 /* one long word: cut it */
    }
    if (take > 23u) take = 23u;
    memcpy(lines[n], s, take);
    while (take > 0u && lines[n][take - 1u] == ' ') take--;
    lines[n][take] = '\0';
    n++;
    s += (take == 0u) ? 1u : take;
  }
  return n;
}

/* The frame between y0 and y1 (UI_W wide). */
void ui_host_page_render(int y0, int y1)
{
  char s[24];
  gfx_fill_rect(0, y0, UI_W, 13, GFX_BLACK);
  ui_text_center(y0 + 1, "FROM COMPUTER", UF_12, GFX_WHITE);
  gfx_rect(0, y0, UI_W, y1 - y0, GFX_BLACK);
  gfx_rect(1, y0, UI_W - 2, y1 - y0 - 1, GFX_BLACK);
  int y = y0 + 16;
  for (uint8_t i = 0; i < hp.pg.n; i++) {
    const host_gauge_t *g = &hp.pg.g[i];
    ui_text(5, y, g->label, UF_12, GFX_BLACK);
    if (g->text[0]) ui_text_right(UI_W - 5, y, g->text, UF_12, GFX_BLACK);
    y += 12;
    if (g->pct != HOST_PAGE_NO_BAR) {
      gfx_rect(5, y, UI_W - 10, 5, GFX_BLACK);
      gfx_fill_rect(6, y + 1, ((UI_W - 12) * g->pct + 50) / 100, 3, GFX_BLACK);
      y += 7;
    } else {
      y += 1;
    }
  }
  hp.note_pages = 1;
  if (hp.pg.note[0]) {
    if (hp.pg.n) {
      ui_hline_dotted(5, y + 1, UI_W - 10);
      y += 4;
    }
    static char lines[NOTE_LINES_MAX * 2u][24];
    unsigned cols = (unsigned)((UI_W - 10) / ui_text_w("M", UF_12));
    uint8_t n = wrap(hp.pg.note, cols < 23u ? cols : 23u, lines);
    int room = (y1 - 3 - y) / LINE_H;
    if (room < 1) room = 1;
    uint8_t per = (uint8_t)room;
    hp.note_pages = (uint8_t)((n + per - 1u) / per);
    if (hp.note_pages > 1u) {
      per = (uint8_t)(room - 1);                    /* the last line counts the pages */
      if (per == 0u) per = 1u;
      hp.note_pages = (uint8_t)((n + per - 1u) / per);
    }
    if (hp.note_page >= hp.note_pages) hp.note_page = 0;
    for (uint8_t k = 0; k < per && hp.note_page * per + k < n; k++) {
      ui_text(5, y + k * LINE_H, lines[hp.note_page * per + k], UF_12, GFX_BLACK);
    }
    if (hp.note_pages > 1u) {
      snprintf(s, sizeof(s), "%u/%u", (unsigned)hp.note_page + 1u, (unsigned)hp.note_pages);
      ui_text_right(UI_W - 5, y1 - 3 - LINE_H, s, UF_12, GFX_BLACK);
    }
  } else if (hp.pg.n == 0u) {
    ui_text_center(y + 4, "(nothing)", UF_12, GFX_BLACK);
  }
  hp.drawn_ms = HAL_GetTick();
  hp.drawn_active = true;
  hp.pending = hp.pending_note = false;
}

/* Main loop: the idle screen follows the page (comes, goes stale, turns a long note's page). */
void ui_host_page_tick(uint32_t now)
{
  if (ui_current() != UI_IDLE) {
    hp.drawn_active = false;
    return;
  }
  if (display_busy()) return;
  bool active = ui_host_page_active();
  if (active != hp.drawn_active) {
    if (!active) hp.drawn_active = false;
    ui_redraw();
    return;
  }
  if (!active) return;
  if (hp.pending && (now - hp.drawn_ms) >= (hp.pending_note ? NOTE_REDRAW_MS : PAGE_REDRAW_MS)) {
    ui_redraw();
    return;
  }
  if (hp.note_pages > 1u && (now - hp.flip_ms) >= NOTE_FLIP_MS) {
    hp.flip_ms = now;
    hp.note_page = (uint8_t)((hp.note_page + 1u) % hp.note_pages);
    ui_redraw();
  }
}

/* A gauge text that says something failed ("FAIL", "error", "down", "!..."). */
static bool says_failed(const char *t)
{
  char b[5] = { 0 };
  for (unsigned i = 0; i < 4u && t[i]; i++) b[i] = (char)((t[i] >= 'A' && t[i] <= 'Z') ? t[i] + 32 : t[i]);
  return t[0] == '!' || strncmp(b, "fail", 4) == 0 || strncmp(b, "err", 3) == 0 || strncmp(b, "down", 4) == 0;
}

/* What Vix makes of the page (ui_vix.c): 2 a gauge over 90 % or failed, 1 over 75 %, 0 fine. */
int ui_host_page_worry(void)
{
  if (!ui_host_page_active()) return 0;
  int w = 0;
  for (uint8_t i = 0; i < hp.pg.n; i++) {
    const host_gauge_t *g = &hp.pg.g[i];
    bool bar = g->pct != HOST_PAGE_NO_BAR;
    if ((bar && g->pct >= 90u) || says_failed(g->text)) return 2;
    if (bar && g->pct >= 75u) w = 1;
  }
  return w;
}

/* For the console: what the page holds (never secret: the computer's own words). */
void ui_host_page_info(bool *have, uint8_t *gauges, uint32_t *age_ms, bool *note, uint8_t *page, uint8_t *pages)
{
  *have = hp.have;
  *gauges = hp.pg.n;
  *age_ms = hp.have ? HAL_GetTick() - hp.t_ms : 0u;
  *note = hp.pg.note[0] != '\0';
  *page = hp.note_page;
  *pages = hp.note_pages;
}
