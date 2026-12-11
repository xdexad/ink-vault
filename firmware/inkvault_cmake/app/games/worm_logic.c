/* "worm" game logic, see worm_logic.h. */
#include "worm_logic.h"

#include <stdlib.h>
#include <string.h>

static const int8_t DX[4] = { 0, 1, 0, -1 };
static const int8_t DY[4] = { -1, 0, 1, 0 };

static uint32_t rnd(wm_game_t *g)
{
  uint32_t x = g->rng;
  x ^= x << 13;
  x ^= x >> 17;
  x ^= x << 5;
  g->rng = x;
  return x;
}

static uint16_t tail_slot(const wm_game_t *g)
{
  return (uint16_t)((g->head + WM_CELLS - (g->len - 1u)) % WM_CELLS);
}

void wm_segment(const wm_game_t *g, int i, int *x, int *y)
{
  uint16_t c = g->body[(g->head + WM_CELLS - (unsigned)i) % WM_CELLS];
  *x = c % WM_W;
  *y = c / WM_W;
}

/* A new packet on a free cell, every free cell equally likely; none left: the grid is full. */
static void spawn_packet(wm_game_t *g)
{
  int free_cells = 0;
  for (int y = 0; y < WM_H; y++)
    for (int x = 0; x < WM_W; x++) free_cells += g->cell[y][x] == WM_EMPTY;
  g->px = g->py = -1;
  if (free_cells == 0) {
    g->over = true;
    return;
  }
  int k = (int)(rnd(g) % (uint32_t)free_cells);
  for (int y = 0; y < WM_H; y++)
    for (int x = 0; x < WM_W; x++)
      if (g->cell[y][x] == WM_EMPTY && k-- == 0) {
        g->px = (int8_t)x;
        g->py = (int8_t)y;
        return;
      }
}

/* One more firewall cell: inside the grid (two cells from the edge), on a free cell, not next to
 * another firewall cell (diagonals included) and at least four steps from the head. Skipped when
 * a few tries find no such cell. */
static void add_wall(wm_game_t *g)
{
  if (g->walls >= WM_WALLS_MAX) return;
  int hx, hy;
  wm_segment(g, 0, &hx, &hy);
  for (int tries = 0; tries < 64; tries++) {
    int x = 2 + (int)(rnd(g) % (WM_W - 4)), y = 2 + (int)(rnd(g) % (WM_H - 4));
    if (g->cell[y][x] != WM_EMPTY || (x == g->px && y == g->py)) continue;
    if (abs(x - hx) + abs(y - hy) < 4) continue;
    bool near = false;
    for (int dy = -1; dy <= 1; dy++)
      for (int dx = -1; dx <= 1; dx++) near |= g->cell[y + dy][x + dx] == WM_WALL;
    if (near) continue;
    g->cell[y][x] = WM_WALL;
    g->walls++;
    return;
  }
}

void wm_new(wm_game_t *g, uint32_t seed)
{
  memset(g, 0, sizeof(*g));
  g->rng = seed ? seed : 0x2545F491u;
  g->level = 1;
  g->dir = g->moved = WM_UP;
  g->len = WM_START_LEN;
  g->head = WM_START_LEN - 1;
  for (int i = 0; i < WM_START_LEN; i++) {             /* body[0] is the tail */
    int y = WM_START_Y + (WM_START_LEN - 1 - i);
    g->body[i] = (uint16_t)(y * WM_W + WM_START_X);
    g->cell[y][WM_START_X] = WM_BODY;
  }
  g->crash_x = g->crash_y = -1;
  spawn_packet(g);
}

int wm_at(const wm_game_t *g, int x, int y)
{
  if (x < 0 || x >= WM_W || y < 0 || y >= WM_H) return WM_WALL;
  if (x == g->px && y == g->py) return WM_PACKET;
  if (g->cell[y][x] == WM_BODY) {
    int hx, hy;
    wm_segment(g, 0, &hx, &hy);
    return x == hx && y == hy ? WM_HEAD : WM_BODY;
  }
  return g->cell[y][x];
}

uint32_t wm_period_ms(const wm_game_t *g)
{
  int p = 800 - 25 * (g->level - 1);
  return p < 600 ? 600u : (uint32_t)p;
}

uint32_t wm_points(const wm_game_t *g)
{
  return 10u * g->level;
}

const char *wm_heading_name(int dir)
{
  static const char *const names[4] = { "up", "right", "down", "left" };
  return dir >= 0 && dir < 4 ? names[dir] : "?";
}

static uint8_t rotate(uint8_t dir, int turn)
{
  return (uint8_t)((dir + 4 + turn) % 4);
}

bool wm_turn(wm_game_t *g, int turn)
{
  if (g->over || (turn != -1 && turn != 1)) return false;
  if (g->dir == g->moved) {                           /* no turn yet since the last step */
    g->dir = rotate(g->dir, turn);
    return true;
  }
  if (g->queued) return false;
  g->queued = (int8_t)turn;
  return true;
}

static void crash(wm_game_t *g, int x, int y)
{
  g->over = true;
  g->crash_x = (int8_t)x;
  g->crash_y = (int8_t)y;
}

void wm_step(wm_game_t *g)
{
  g->ate = 0;
  if (g->over) return;
  g->steps++;
  int hx, hy;
  wm_segment(g, 0, &hx, &hy);
  int nx = hx + DX[g->dir], ny = hy + DY[g->dir];
  g->moved = g->dir;
  if (nx < 0 || nx >= WM_W || ny < 0 || ny >= WM_H) {
    crash(g, -1, -1);
    return;
  }
  uint16_t c = (uint16_t)(ny * WM_W + nx), tail = g->body[tail_slot(g)];
  if (g->cell[ny][nx] == WM_WALL || (g->cell[ny][nx] == WM_BODY && (c != tail || g->grow))) {
    crash(g, nx, ny);                                 /* the tail moves away unless it grows */
    return;
  }
  bool eat = nx == g->px && ny == g->py;
  if (eat) g->grow++;
  if (g->grow) {
    g->grow--;
    g->len++;
  } else {
    g->cell[tail / WM_W][tail % WM_W] = WM_EMPTY;
  }
  g->head = (uint16_t)((g->head + 1u) % WM_CELLS);
  g->body[g->head] = c;
  g->cell[ny][nx] = WM_BODY;
  if (eat) {
    g->ate = 1;
    g->score += wm_points(g);
    g->eaten++;
    if (g->eaten % WM_LEVEL_PACKETS == 0u) {
      g->level++;
      add_wall(g);
    }
    spawn_packet(g);
  }
  if (g->queued) {
    g->dir = rotate(g->dir, g->queued);
    g->queued = 0;
  }
}
