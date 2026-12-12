/* "packer" game screen, see packer.h; game logic in packer_logic.c. */
#include "packer.h"

#include <stdio.h>
#include <string.h>

#include "console.h"
#include "crypto.h"
#include "games.h"
#include "main.h"
#include "packer_logic.h"
#include "ui.h"
#include "ui_internal.h"
#include "vault.h"

#define CELL_W  28
#define CELL_H  36
#define GAP     3
#define GRID_X  0                                  /* grid frame: x 0..126, y 36..194 */
#define GRID_Y  36
#define GRID_W  (PK_N * (CELL_W + GAP) + GAP)
#define GRID_H  (PK_N * (CELL_H + GAP) + GAP)
#define HEAD_Y  (UI_TOP + 3)                       /* goal / biggest block */
#define INFO_Y  (GRID_Y + GRID_H + 5)              /* moves, best, the quit hint: y 199..238 */
#define NOTCH   5                                  /* cut top-right corner of a block */

static struct {
  bool on;
  uint32_t best;                                   /* best score since boot (RAM only) */
  pk_game_t g;
} p;

static void new_game(void)
{
  uint32_t seed = 0;
  (void)crypto_random(&seed, sizeof(seed));      /* 0 on failure: the logic uses a constant */
  pk_new(&p.g, seed);
  p.on = true;
}

void packer_open(void)
{
  if (vault_state() != VAULT_UNLOCKED) return;
  new_game();
  games_set(GAME_PACKER);
  ui_go(UI_GAME, false);
}

void packer_stop(void)
{
  if (p.g.score > p.best) p.best = p.g.score;
  memset(&p.g, 0, sizeof(p.g));
  p.on = false;
}

static void quit(void)
{
  packer_stop();
  ui_menu_open();
}

/* ------------------------------------------------------------------ */

/* Outline of a block with its top-right corner cut by n pixels. */
static void notched_frame(int x, int y, int w, int h, int n, gfx_color_t c)
{
  gfx_hline(x, y, w - n, c);
  gfx_hline(x, y + h - 1, w, c);
  gfx_vline(x, y, h, c);
  gfx_vline(x + w - 1, y + n, h - n, c);
  for (int i = 1; i < n; i++) gfx_pixel(x + w - 1 - n + i, y + i, c);
}

/* Solid block with its top-right corner cut by n pixels. */
static void notched_fill(int x, int y, int w, int h, int n, gfx_color_t c)
{
  gfx_fill_rect(x, y + n, w, h - n, c);
  for (int i = 0; i < n; i++) gfx_hline(x, y + i, w - n + i, c);
}

/* An empty cell: four corner brackets. */
static void slot(int x, int y)
{
  const int a = 4, r = x + CELL_W - 1, b = y + CELL_H - 1;
  gfx_hline(x, y, a, GFX_BLACK);     gfx_vline(x, y, a, GFX_BLACK);
  gfx_hline(r - a + 1, y, a, GFX_BLACK); gfx_vline(r, y, a, GFX_BLACK);
  gfx_hline(x, b, a, GFX_BLACK);     gfx_vline(x, b - a + 1, a, GFX_BLACK);
  gfx_hline(r - a + 1, b, a, GFX_BLACK); gfx_vline(r, b - a + 1, a, GFX_BLACK);
}

/* A block of size class e. Bigger classes look heavier: up to 8K an outline, up to 128K an
 * outline with a solid top strip, up to 1M solid, the goal and above solid with a white inner
 * outline. The gauge at the bottom fills towards the goal; a block that just came in has a
 * dashed outline. */
static void block(int x, int y, uint8_t e, bool fresh)
{
  bool solid = e >= 9u;
  gfx_color_t ink = solid ? GFX_WHITE : GFX_BLACK;
  if (fresh) {
    ui_rect_dashed(x, y, CELL_W, CELL_H);
  } else if (solid) {
    notched_fill(x, y, CELL_W, CELL_H, NOTCH, GFX_BLACK);
    if (e >= PK_GOAL) notched_frame(x + 2, y + 2, CELL_W - 4, CELL_H - 4, NOTCH - 2, GFX_WHITE);
  } else {
    notched_frame(x, y, CELL_W, CELL_H, NOTCH, GFX_BLACK);
    if (e >= 5u) notched_fill(x, y, CELL_W, NOTCH, NOTCH, GFX_BLACK);
  }
  char s[PK_LABEL_MAX];
  pk_label(e, s);
  ui_font_t f = strlen(s) <= 2u ? UF_14B : UF_12;      /* "64K", "512K": the narrow font */
  int tw = ui_text_w(s, f);
  ui_text(x + (CELL_W - tw) / 2, y + (f == UF_14B ? 8 : 9), s, f, ink);
  const int gw = CELL_W - 10, gx = x + 5, gy = y + CELL_H - 10;
  int fill = (int)(e > PK_GOAL ? PK_GOAL : e) * (gw - 2) / PK_GOAL;
  gfx_rect(gx, gy, gw, 5, ink);
  if (fill > 0) gfx_fill_rect(gx + 1, gy + 1, fill, 3, ink);
}

void packer_render(bool full)
{
  (void)full;
  char s[32], l[PK_LABEL_MAX];
  const pk_game_t *g = &p.g;
  snprintf(s, sizeof(s), "%lu", (unsigned long)g->score);
  ui_status_bar("packer", s, false);

  pk_label(PK_GOAL, l);
  snprintf(s, sizeof(s), g->goal ? "%s packed!" : "goal %s", l);
  ui_text(UI_MARGIN, HEAD_Y, s, UF_12, GFX_BLACK);
  pk_label(g->top, l);
  snprintf(s, sizeof(s), "top %s", l);
  ui_text_right(UI_W - UI_MARGIN, HEAD_Y, s, UF_12, GFX_BLACK);

  gfx_rect(GRID_X, GRID_Y, GRID_W, GRID_H, GFX_BLACK);
  for (int r = 0; r < PK_N; r++)
    for (int c = 0; c < PK_N; c++) {
      int x = GRID_X + GAP + c * (CELL_W + GAP), y = GRID_Y + GAP + r * (CELL_H + GAP);
      uint8_t e = g->cell[r][c];
      if (e) block(x, y, e, c == g->new_x && r == g->new_y);
      else slot(x, y);
    }

  snprintf(s, sizeof(s), "moves %lu", (unsigned long)g->moves);
  ui_text(UI_MARGIN, INFO_Y, s, UF_12, GFX_BLACK);
  snprintf(s, sizeof(s), "best %lu", (unsigned long)(g->score > p.best ? g->score : p.best));
  ui_text(UI_MARGIN, INFO_Y + 13, s, UF_12, GFX_BLACK);

  if (g->over) {
    gfx_fill_rect(10, 90, 108, 50, GFX_WHITE);
    gfx_rect(10, 90, 108, 50, GFX_BLACK);
    ui_text_center(97, "GAME OVER", UF_14B, GFX_BLACK);
    snprintf(s, sizeof(s), "score %lu", (unsigned long)g->score);
    ui_text_center(118, s, UF_12, GFX_BLACK);
    ui_key_t k[5] = { { NULL, UK_NORMAL, -1 }, { NULL, UK_NORMAL, -1 }, { "QUIT", UK_NORMAL, -1 },
                      { NULL, UK_NORMAL, -1 }, { "AGAIN", UK_PRIMARY, -1 } };
    ui_softkeys(k);
    return;
  }
  ui_text(UI_MARGIN, INFO_Y + 28, "B2+B3 together: quit", UF_12, GFX_BLACK);
  /* top row up (B1) / down (B4), bottom row left (B2) / right (B3) */
  ui_key_t k[5] = { { NULL, UK_NORMAL, -1 }, { UI_SYM_UP " UP", UK_NORMAL, -1 }, { "< LEFT", UK_NORMAL, -1 },
                    { "RIGHT >", UK_NORMAL, -1 }, { UI_SYM_DOWN " DOWN", UK_NORMAL, -1 } };
  ui_softkeys(k);
}

void packer_event(const button_evt_t *e)
{
  if (!p.on || vault_state() != VAULT_UNLOCKED) {
    quit();
    return;
  }
  if (e->type == BTN_EVT_CHORD && e->mask == (BUTTON_MASK(2) | BUTTON_MASK(3))) {   /* both lower keys */
    quit();
    return;
  }
  if (e->type != BTN_EVT_SHORT) return;
  if (p.g.over) {
    if (e->button == 4) { new_game(); ui_redraw(); }
    else if (e->button == 2) quit();
    return;
  }
  static const int8_t dir[5] = { -1, PK_UP, PK_LEFT, PK_RIGHT, PK_DOWN };   /* by button */
  if (e->button < 1 || e->button > 4) return;
  if (!pk_move(&p.g, dir[e->button])) return;   /* nothing moved: no new block, no refresh */
  if (p.g.over && p.g.score > p.best) p.best = p.g.score;
  ui_redraw();
}

void packer_tick(void)
{
  if (!p.on) {
    if (ui_current() == UI_GAME) ui_menu_open();   /* came back after a request: the game is over */
    return;
  }
  if (vault_state() != VAULT_UNLOCKED) {      /* the vault closed under the game: full UI lock */
    packer_stop();
    if (ui_current() == UI_GAME) ui_lock();
    return;
  }
  if (ui_current() != UI_GAME) packer_stop(); /* lock, idle screen, companion request: end now */
}

/* ------------------------------------------------------------------ */

void packer_cmd(int argc, char **argv)
{
  const char *sub = argc > 1 ? argv[1] : "start";
  if (strcmp(sub, "start") == 0) {
    if (vault_state() != VAULT_UNLOCKED) {
      console_puts("packer: unlock the vault first\n");
      return;
    }
    ui_screen_t cur = ui_current();
    if (cur != UI_LIST && cur != UI_MENU && cur != UI_GAME) {
      console_printf("packer: open the entry list or the menu first (screen %s)\n", ui_screen_name());
      return;
    }
    packer_open();
    console_puts("packer: started (B1 up, B4 down, B2 left, B3 right, B2+B3 quits)\n");
  } else if (strcmp(sub, "state") == 0) {
    const pk_game_t *g = &p.g;
    char l[PK_LABEL_MAX];
    pk_label(g->top, l);
    console_printf("packer: %s, score %lu, moves %lu, top %s, free %d%s%s\n", p.on ? "running" : "off",
                   (unsigned long)g->score, (unsigned long)g->moves, l[0] ? l : "-", pk_free(g),
                   g->goal ? ", GOAL" : "", g->over ? ", GAME OVER" : "");
    if (!p.on) return;
    console_printf("  new block %d %d\n", g->new_x, g->new_y);
    for (int y = 0; y < PK_N; y++) {
      char row[PK_N * 5 + 3];                   /* "|   1K    .   2K  64K|": labels right-aligned in 5 */
      memset(row, ' ', sizeof(row));
      row[0] = '|';
      for (int x = 0; x < PK_N; x++) {
        pk_label(g->cell[y][x], l);
        if (!l[0]) strcpy(l, ".");
        size_t n = strlen(l) > 4u ? 4u : strlen(l);
        memcpy(row + 1 + x * 5 + (5 - n), l, n);
      }
      row[PK_N * 5 + 1] = '|';
      row[PK_N * 5 + 2] = '\0';
      console_printf("  %s\n", row);
    }
  } else if (strcmp(sub, "quit") == 0) {
    if (p.on && ui_current() == UI_GAME) quit(); else packer_stop();
    console_puts("packer: off\n");
  } else {
    console_puts("usage: packer [start|state|quit]\n");
  }
}
