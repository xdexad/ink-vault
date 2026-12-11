/* "worm" game screen, see worm.h; game logic in worm_logic.c. */
#include "worm.h"

#include <stdio.h>
#include <string.h>

#include "console.h"
#include "crypto.h"
#include "display.h"
#include "games.h"
#include "main.h"
#include "ui.h"
#include "ui_internal.h"
#include "vault.h"
#include "worm_logic.h"

#define CELL    8
#define FIELD_Y UI_TOP                    /* grid: y 18..209 */
#define INFO_Y  (FIELD_Y + WM_H * CELL + 3)

static struct {
  bool on, paused;
  uint32_t t_step;
  uint32_t best;                          /* best score since boot (RAM only) */
  wm_game_t g;
} w;

/* Original 8 x 8 drawings for this game; '#' = black. The head is drawn facing up and turned
 * to the heading; body segments leave a one-pixel margin that joints to the neighbours close. */
typedef const char *const sprite_t[8];
static sprite_t HEAD = { ".#....#.", "..#..#..", ".######.", "##.##.##", "########", "#.####.#", ".######.", ".######." };
static sprite_t SEG[2] = {
  { "........", ".######.", ".#.##.#.", ".##..##.", ".##..##.", ".#.##.#.", ".######.", "........" },
  { "........", ".######.", ".##..##.", ".#.##.#.", ".#.##.#.", ".##..##.", ".######.", "........" },
};
static sprite_t TAIL = { "........", "........", "..####..", "..#..#..", "..#..#..", "..####..", "........", "........" };
static sprite_t PACKET = { "........", ".######.", "#......#", "#.#.##.#", "#.##.#.#", "#......#", ".######.", "........" };
static sprite_t FIRE = { "...#....", "..##..#.", ".###.##.", ".######.", "########", "##.##.##", "#..#...#", "########" };
static sprite_t CRASH = { "#......#", ".#.##.#.", "..#..#..", ".#.##.#.", ".#.##.#.", "..#..#..", ".#.##.#.", "#......#" };

/* Draw sprite s in cell (cx, cy) turned by rot quarter turns clockwise, optionally inverted. */
static void sprite(sprite_t s, int cx, int cy, int rot, bool invert)
{
  int x0 = cx * CELL, y0 = FIELD_Y + cy * CELL;
  if (invert) gfx_fill_rect(x0, y0, CELL, CELL, GFX_BLACK);
  for (int y = 0; y < 8; y++)
    for (int x = 0; x < 8; x++) {
      if (s[y][x] != '#') continue;
      int px = x, py = y;
      if (rot == WM_RIGHT) { px = 7 - y; py = x; }
      else if (rot == WM_DOWN) { px = 7 - x; py = 7 - y; }
      else if (rot == WM_LEFT) { px = y; py = 7 - x; }
      gfx_pixel(x0 + px, y0 + py, invert ? GFX_WHITE : GFX_BLACK);
    }
}

/* Close the margin of segment (x, y) towards its neighbour (nx, ny). */
static void joint(int x, int y, int nx, int ny)
{
  int x0 = x * CELL, y0 = FIELD_Y + y * CELL;
  if (nx == x + 1) gfx_fill_rect(x0 + 7, y0 + 2, 1, 4, GFX_BLACK);
  else if (nx == x - 1) gfx_fill_rect(x0, y0 + 2, 1, 4, GFX_BLACK);
  else if (ny == y + 1) gfx_fill_rect(x0 + 2, y0 + 7, 4, 1, GFX_BLACK);
  else if (ny == y - 1) gfx_fill_rect(x0 + 2, y0, 4, 1, GFX_BLACK);
}

static void new_game(void)
{
  uint32_t seed = 0;
  (void)crypto_random(&seed, sizeof(seed));   /* 0 on failure: the logic uses a constant */
  wm_new(&w.g, seed);
  w.t_step = HAL_GetTick();
  w.paused = false;
  w.on = true;
}

void worm_open(void)
{
  if (vault_state() != VAULT_UNLOCKED) return;
  new_game();
  games_set(GAME_WORM);
  ui_go(UI_GAME, false);
}

void worm_stop(void)
{
  if (w.g.score > w.best) w.best = w.g.score;
  memset(&w.g, 0, sizeof(w.g));
  w.on = false;
}

static void quit(void)
{
  worm_stop();
  ui_menu_open();
}

/* ------------------------------------------------------------------ */

void worm_render(bool full)
{
  (void)full;
  char s[24];
  const wm_game_t *g = &w.g;
  snprintf(s, sizeof(s), "%lu", (unsigned long)g->score);
  ui_status_bar("worm", s, false);
  for (int y = 0; y < WM_H; y++)
    for (int x = 0; x < WM_W; x++)
      if (g->cell[y][x] == WM_WALL) sprite(FIRE, x, y, WM_UP, false);
  if (g->px >= 0) sprite(PACKET, g->px, g->py, WM_UP, false);
  for (int i = (int)g->len - 1; i >= 1; i--) {
    int x, y, nx, ny;
    wm_segment(g, i, &x, &y);
    wm_segment(g, i - 1, &nx, &ny);
    if (i == (int)g->len - 1) {               /* the tail: a small cell with a thin link */
      int x0 = x * CELL, y0 = FIELD_Y + y * CELL;
      sprite(TAIL, x, y, WM_UP, false);
      if (nx != x) gfx_fill_rect(nx > x ? x0 + 6 : x0, y0 + 3, 2, 2, GFX_BLACK);
      else gfx_fill_rect(x0 + 3, ny > y ? y0 + 6 : y0, 2, 2, GFX_BLACK);
      continue;
    }
    sprite(SEG[i & 1], x, y, WM_UP, false);
    joint(x, y, nx, ny);
    wm_segment(g, i + 1, &nx, &ny);
    joint(x, y, nx, ny);
  }
  int hx, hy;
  wm_segment(g, 0, &hx, &hy);
  if (g->over && g->crash_x >= 0) sprite(CRASH, g->crash_x, g->crash_y, WM_UP, false);
  sprite(HEAD, hx, hy, g->dir, g->ate || (g->over && g->crash_x < 0));   /* inverted: a gulp or the edge */
  gfx_hline(0, FIELD_Y + WM_H * CELL + 1, UI_W, GFX_BLACK);

  snprintf(s, sizeof(s), "level %u", g->level);
  ui_text(UI_MARGIN, INFO_Y, s, UF_12, GFX_BLACK);
  snprintf(s, sizeof(s), "length %u", g->len);
  ui_text_right(UI_W - UI_MARGIN, INFO_Y, s, UF_12, GFX_BLACK);
  snprintf(s, sizeof(s), "best %lu", (unsigned long)(g->score > w.best ? g->score : w.best));
  ui_text(UI_MARGIN, INFO_Y + 13, s, UF_12, GFX_BLACK);

  if (g->over || w.paused) {
    gfx_fill_rect(10, 80, 108, 50, GFX_WHITE);
    gfx_rect(10, 80, 108, 50, GFX_BLACK);
    ui_text_center(87, g->over ? "GAME OVER" : "PAUSED", UF_14B, GFX_BLACK);
    if (g->over) snprintf(s, sizeof(s), "score %lu", (unsigned long)g->score);
    else snprintf(s, sizeof(s), "B1 continues");
    ui_text_center(108, s, UF_12, GFX_BLACK);
  }
  if (g->over) {
    ui_key_t k[5] = { { NULL, UK_NORMAL, -1 }, { NULL, UK_NORMAL, -1 }, { "QUIT", UK_NORMAL, -1 },
                      { NULL, UK_NORMAL, -1 }, { "AGAIN", UK_PRIMARY, -1 } };
    ui_softkeys(k);
    return;
  }
  /* top row pause (B1), bottom row turn left (B2) / right (B3); B2+B3 together quits */
  ui_key_t k[5] = { { NULL, UK_NORMAL, -1 }, { w.paused ? "GO" : "PAUSE", UK_NORMAL, -1 }, { "LEFT", UK_NORMAL, -1 },
                    { "RIGHT", UK_NORMAL, -1 }, { NULL, UK_PRIMARY, -1 } };
  ui_softkeys(k);
}

void worm_event(const button_evt_t *e)
{
  if (!w.on || vault_state() != VAULT_UNLOCKED) {
    quit();
    return;
  }
  if (e->type == BTN_EVT_CHORD && e->mask == (BUTTON_MASK(2) | BUTTON_MASK(3))) {   /* both lower keys */
    quit();
    return;
  }
  bool shortp = e->type == BTN_EVT_SHORT;
  if (w.g.over) {
    if (shortp && e->button == 4) { new_game(); ui_redraw(); }
    else if (shortp && e->button == 2) quit();
    return;
  }
  if (shortp && e->button == 1) {
    w.paused = !w.paused;
    w.t_step = HAL_GetTick();
    ui_redraw();
    return;
  }
  if (w.paused || (e->button != 2 && e->button != 3)) return;
  int turn = e->button == 2 ? -1 : 1, n = shortp ? 1 : e->type == BTN_EVT_DOUBLE ? 2 : 0;
  bool changed = false;
  for (int i = 0; i < n; i++) changed |= wm_turn(&w.g, turn);
  if (changed) ui_redraw();                 /* the head shows the new heading at once */
}

void worm_tick(void)
{
  if (!w.on) {
    if (ui_current() == UI_GAME) ui_menu_open();   /* came back after a request: the game is over */
    return;
  }
  if (vault_state() != VAULT_UNLOCKED) {      /* the vault closed under the game: full UI lock */
    worm_stop();
    if (ui_current() == UI_GAME) ui_lock();
    return;
  }
  if (ui_current() != UI_GAME) {              /* lock, idle screen, companion request: end now */
    worm_stop();
    return;
  }
  uint32_t now = HAL_GetTick();
  if (w.g.over || w.paused || display_busy() || now - w.t_step < wm_period_ms(&w.g)) return;
  w.t_step = now;
  wm_step(&w.g);
  if (w.g.over && w.g.score > w.best) w.best = w.g.score;
  ui_redraw();
}

/* ------------------------------------------------------------------ */

static char cell_char(const wm_game_t *g, int x, int y)
{
  if (g->over && x == g->crash_x && y == g->crash_y) return 'X';
  switch (wm_at(g, x, y)) {
    case WM_HEAD:   return "^>v<"[g->dir];
    case WM_BODY:   return 'o';
    case WM_WALL:   return '#';
    case WM_PACKET: return '*';
    default:        return '.';
  }
}

void worm_cmd(int argc, char **argv)
{
  const char *sub = argc > 1 ? argv[1] : "start";
  if (strcmp(sub, "start") == 0) {
    if (vault_state() != VAULT_UNLOCKED) {
      console_puts("worm: unlock the vault first\n");
      return;
    }
    ui_screen_t cur = ui_current();
    if (cur != UI_LIST && cur != UI_MENU && cur != UI_GAME) {
      console_printf("worm: open the entry list or the menu first (screen %s)\n", ui_screen_name());
      return;
    }
    worm_open();
    console_puts("worm: started (B2 turn left, B3 turn right, B1 pause, B2+B3 quits)\n");
  } else if (strcmp(sub, "state") == 0) {
    const wm_game_t *g = &w.g;
    int hx = -1, hy = -1;
    if (g->len) wm_segment(g, 0, &hx, &hy);
    console_printf("worm: %s, score %lu, length %u, head %d %d, heading %s, step %lu%s%s\n",
                   w.on ? "running" : "off", (unsigned long)g->score, g->len, hx, hy, wm_heading_name(g->dir),
                   (unsigned long)g->steps, w.paused ? ", PAUSED" : "", g->over ? ", GAME OVER" : "");
    if (!w.on) return;
    console_printf("  level %u, packets %u, firewall cells %u, packet %d %d\n", g->level, g->eaten, g->walls,
                   g->px, g->py);
    for (int y = 0; y < WM_H; y++) {
      char row[WM_W + 3];
      row[0] = '|';
      for (int x = 0; x < WM_W; x++) row[x + 1] = cell_char(g, x, y);
      row[WM_W + 1] = '|';
      row[WM_W + 2] = '\0';
      console_printf("  %s\n", row);
    }
  } else if (strcmp(sub, "quit") == 0) {
    if (w.on && ui_current() == UI_GAME) quit(); else worm_stop();
    console_puts("worm: off\n");
  } else {
    console_puts("usage: worm [start|state|quit]\n");
  }
}
