/* "packer" game logic, see packer_logic.h. */
#include "packer_logic.h"

#include <stdio.h>
#include <string.h>

static uint32_t rnd(pk_game_t *g)
{
  uint32_t x = g->rng;
  x ^= x << 13;
  x ^= x >> 17;
  x ^= x << 5;
  g->rng = x;
  return x;
}

int pk_free(const pk_game_t *g)
{
  int n = 0;
  for (int y = 0; y < PK_N; y++)
    for (int x = 0; x < PK_N; x++) n += g->cell[y][x] == 0u;
  return n;
}

/* A new block on a free cell, every free cell equally likely: 2K one time in PK_TWO_IN, else 1K. */
static void spawn(pk_game_t *g)
{
  int n = pk_free(g);
  g->new_x = g->new_y = -1;
  if (n == 0) return;
  int k = (int)(rnd(g) % (uint32_t)n);
  uint8_t e = rnd(g) % PK_TWO_IN == 0u ? 2u : 1u;
  for (int y = 0; y < PK_N; y++)
    for (int x = 0; x < PK_N; x++)
      if (g->cell[y][x] == 0u && k-- == 0) {
        g->cell[y][x] = e;
        g->new_x = (int8_t)x;
        g->new_y = (int8_t)y;
        if (e > g->top) g->top = e;
        return;
      }
}

void pk_new(pk_game_t *g, uint32_t seed)
{
  memset(g, 0, sizeof(*g));
  g->rng = seed ? seed : 0x6A09E667u;
  for (int i = 0; i < PK_START; i++) spawn(g);
  g->new_x = g->new_y = -1;                  /* the first blocks are not "new" */
}

/* Cell i (0 = the edge the push goes to) of line l for direction dir. */
static void line_cell(int dir, int l, int i, int *x, int *y)
{
  switch (dir) {
    case PK_UP:    *x = l;          *y = i;          break;
    case PK_DOWN:  *x = l;          *y = PK_N - 1 - i; break;
    case PK_LEFT:  *x = i;          *y = l;          break;
    default:       *x = PK_N - 1 - i; *y = l;        break;   /* PK_RIGHT */
  }
}

/* Push one line: blocks slide to cell 0, two equal neighbours (after the gaps close) pack into
 * one, nearest the edge first; a packed block does not pack again. out[i] the new line,
 * packed bit i set where a block was packed. Returns the points (K) of the packed blocks. */
static uint32_t push_line(const uint8_t in[PK_N], uint8_t out[PK_N], uint8_t *packed)
{
  uint32_t points = 0;
  int n = 0;
  bool can_pack = false;                     /* out[n - 1] may still take an equal block */
  memset(out, 0, PK_N);
  *packed = 0;
  for (int i = 0; i < PK_N; i++) {
    uint8_t e = in[i];
    if (!e) continue;
    if (can_pack && out[n - 1] == e) {
      out[n - 1] = (uint8_t)(e + 1u);
      *packed |= (uint8_t)(1u << (n - 1));
      points += pk_value_k((uint8_t)(e + 1u));
      can_pack = false;
    } else {
      out[n++] = e;
      can_pack = true;
    }
  }
  return points;
}

bool pk_can_push(const pk_game_t *g, int dir)
{
  if (dir < PK_UP || dir > PK_LEFT) return false;
  for (int l = 0; l < PK_N; l++) {
    uint8_t in[PK_N], out[PK_N], packed;
    for (int i = 0; i < PK_N; i++) {
      int x, y;
      line_cell(dir, l, i, &x, &y);
      in[i] = g->cell[y][x];
    }
    (void)push_line(in, out, &packed);
    if (memcmp(in, out, PK_N) != 0) return true;
  }
  return false;
}

bool pk_can_move(const pk_game_t *g)
{
  for (int d = PK_UP; d <= PK_LEFT; d++)
    if (pk_can_push(g, d)) return true;
  return false;
}

bool pk_move(pk_game_t *g, int dir)
{
  if (g->over || dir < PK_UP || dir > PK_LEFT) return false;
  bool changed = false;
  uint16_t packed_cells = 0;
  uint32_t points = 0;
  uint8_t next[PK_N][PK_N];
  for (int l = 0; l < PK_N; l++) {
    uint8_t in[PK_N], out[PK_N], packed;
    for (int i = 0; i < PK_N; i++) {
      int x, y;
      line_cell(dir, l, i, &x, &y);
      in[i] = g->cell[y][x];
    }
    points += push_line(in, out, &packed);
    changed |= memcmp(in, out, PK_N) != 0;
    for (int i = 0; i < PK_N; i++) {
      int x, y;
      line_cell(dir, l, i, &x, &y);
      next[y][x] = out[i];
      if (packed & (1u << i)) packed_cells |= (uint16_t)(1u << (y * PK_N + x));
    }
  }
  if (!changed) return false;
  memcpy(g->cell, next, sizeof(next));
  g->packed = packed_cells;
  g->score += points;
  g->moves++;
  for (int y = 0; y < PK_N; y++)
    for (int x = 0; x < PK_N; x++)
      if (g->cell[y][x] > g->top) g->top = g->cell[y][x];
  if (g->top >= PK_GOAL) g->goal = true;
  spawn(g);
  g->over = !pk_can_move(g);
  return true;
}

uint32_t pk_value_k(uint8_t e)
{
  if (e == 0u || e > 32u) return 0;
  return 1u << (e - 1u);
}

void pk_label(uint8_t e, char out[PK_LABEL_MAX])
{
  static const char units[] = "KMGT";
  if (e == 0u || e > 40u) {
    out[0] = '\0';
    return;
  }
  unsigned k = e - 1u;
  snprintf(out, PK_LABEL_MAX, "%u%c", 1u << (k % 10u), units[k / 10u]);
}

const char *pk_dir_name(int dir)
{
  static const char *const names[4] = { "up", "right", "down", "left" };
  return dir >= PK_UP && dir <= PK_LEFT ? names[dir] : "?";
}
