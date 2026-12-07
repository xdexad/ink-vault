/* Falling-blocks game logic, see tetris_logic.h. */
#include "tetris_logic.h"

#include <string.h>

/* Shapes as 16-bit masks of a 4x4 box, bit (15 - (y*4 + x)), four rotations each.
 * Order: I, O, T, S, Z, J, L. */
static const uint16_t SHAPES[TT_PIECES][4] = {
  { 0x0F00, 0x2222, 0x00F0, 0x4444 },   /* I */
  { 0x6600, 0x6600, 0x6600, 0x6600 },   /* O */
  { 0x4E00, 0x4640, 0x0E40, 0x4C40 },   /* T */
  { 0x6C00, 0x4620, 0x06C0, 0x8C40 },   /* S */
  { 0xC600, 0x2640, 0x0C60, 0x4C80 },   /* Z */
  { 0x8E00, 0x6440, 0x0E20, 0x44C0 },   /* J */
  { 0x2E00, 0x4460, 0x0E80, 0xC440 },   /* L */
};

bool tt_shape_cell(uint8_t k, uint8_t rot, int x, int y)
{
  if (k >= TT_PIECES || x < 0 || x > 3 || y < 0 || y > 3) return false;
  return (SHAPES[k][rot & 3u] >> (15 - (y * 4 + x))) & 1u;
}

static uint32_t rnd(tt_game_t *g)
{
  uint32_t x = g->rng;
  x ^= x << 13;
  x ^= x >> 17;
  x ^= x << 5;
  g->rng = x;
  return x;
}

static uint8_t pick(tt_game_t *g)
{
  return (uint8_t)(rnd(g) % TT_PIECES);
}

/* Does piece k / rot fit with its box at (px, py)? Cells above the well (y < 0) are free. */
static bool fits(const tt_game_t *g, uint8_t k, uint8_t rot, int px, int py)
{
  for (int y = 0; y < 4; y++) {
    for (int x = 0; x < 4; x++) {
      if (!tt_shape_cell(k, rot, x, y)) continue;
      int wx = px + x, wy = py + y;
      if (wx < 0 || wx >= TT_W || wy >= TT_H) return false;
      if (wy >= 0 && g->cell[wy][wx]) return false;
    }
  }
  return true;
}

static void spawn(tt_game_t *g)
{
  g->piece = g->next;
  g->next = pick(g);
  g->rot = 0;
  g->px = 3;
  g->py = 0;
  if (!fits(g, g->piece, g->rot, g->px, g->py)) g->over = true;
}

void tt_new(tt_game_t *g, uint32_t seed)
{
  memset(g, 0, sizeof(*g));
  g->rng = seed ? seed : 0x2545F491u;
  g->next = pick(g);
  spawn(g);
}

bool tt_move(tt_game_t *g, int dx)
{
  if (g->over || !fits(g, g->piece, g->rot, g->px + dx, g->py)) return false;
  g->px = (int8_t)(g->px + dx);
  return true;
}

bool tt_rotate(tt_game_t *g)
{
  static const int8_t kicks[] = { 0, -1, 1, -2, 2 };
  if (g->over) return false;
  uint8_t r = (uint8_t)((g->rot + 1u) & 3u);
  for (unsigned i = 0; i < sizeof(kicks); i++) {
    if (fits(g, g->piece, r, g->px + kicks[i], g->py)) {
      g->rot = r;
      g->px = (int8_t)(g->px + kicks[i]);
      return true;
    }
  }
  return false;
}

static void lock_piece(tt_game_t *g)
{
  for (int y = 0; y < 4; y++) {
    for (int x = 0; x < 4; x++) {
      if (!tt_shape_cell(g->piece, g->rot, x, y)) continue;
      int wy = g->py + y;
      if (wy < 0) {                 /* locked above the top: game over */
        g->over = true;
        continue;
      }
      g->cell[wy][g->px + x] = (uint8_t)(g->piece + 1u);
    }
  }
  /* clear full rows, bottom up */
  uint8_t cleared = 0;
  for (int y = TT_H - 1; y >= 0;) {
    bool full = true;
    for (int x = 0; x < TT_W; x++) {
      if (!g->cell[y][x]) { full = false; break; }
    }
    if (!full) { y--; continue; }
    memmove(&g->cell[1][0], &g->cell[0][0], (size_t)y * TT_W);
    memset(&g->cell[0][0], 0, TT_W);
    cleared++;                       /* same y again: the row above moved down */
  }
  static const uint16_t pts[5] = { 0, 100, 300, 500, 800 };
  g->score += (uint32_t)pts[cleared] * (g->level + 1u);
  g->lines = (uint16_t)(g->lines + cleared);
  g->level = (uint8_t)(g->lines / 10u > 20u ? 20u : g->lines / 10u);
  g->last_clear = cleared;
  if (!g->over) spawn(g);
}

bool tt_step(tt_game_t *g)
{
  if (g->over) return false;
  if (fits(g, g->piece, g->rot, g->px, g->py + 1)) {
    g->py++;
    return false;
  }
  lock_piece(g);
  return true;
}

void tt_drop(tt_game_t *g)
{
  if (g->over) return;
  while (fits(g, g->piece, g->rot, g->px, g->py + 1)) {
    g->py++;
    g->score += 2u;
  }
  lock_piece(g);
}

uint8_t tt_cell(const tt_game_t *g, int x, int y)
{
  if (x < 0 || x >= TT_W || y < 0 || y >= TT_H) return 0;
  if (g->cell[y][x]) return g->cell[y][x];
  if (!g->over) {
    int bx = x - g->px, by = y - g->py;
    if (tt_shape_cell(g->piece, g->rot, bx, by)) return (uint8_t)(g->piece + 1u);
  }
  return 0;
}

uint32_t tt_gravity_ms(const tt_game_t *g)
{
  uint32_t t = 1000u - 50u * g->level;   /* the e-paper refreshes in ~0.8 s: keep it slow */
  return t < 600u ? 600u : t;
}
