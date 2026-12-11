/* "firewall" game logic, see firewall_logic.h. */
#include "firewall_logic.h"

#include <string.h>

#define ALL_ALIVE ((1u << (FW_ROWS * FW_COLS)) - 1u)

static uint32_t rnd(fw_game_t *g)
{
  uint32_t x = g->rng;
  x ^= x << 13;
  x ^= x >> 17;
  x ^= x << 5;
  g->rng = x;
  return x;
}

static bool alive_rc(const fw_game_t *g, int r, int c)
{
  return (g->alive >> (r * FW_COLS + c)) & 1u;
}

static void start_wave(fw_game_t *g)
{
  g->alive = ALL_ALIVE;
  g->ox = (int8_t)((FW_W - (2 * (FW_COLS - 1) + 1)) / 2);
  g->oy = (int8_t)(2 + (g->wave > 1u ? (g->wave - 1u > 4u ? 4u : g->wave - 1u) : 0u));   /* each wave starts lower */
  g->dir = 1;
  g->shot.on = false;
  for (int i = 0; i < FW_BOMBS; i++) g->bomb[i].on = false;
  g->bonus.on = false;
  memset(g->wall, 0, sizeof(g->wall));
  for (int w = 0; w < 4; w++) {                   /* walls at columns 1-2, 5-6, 9-10, 13-14 */
    for (int k = 0; k < 2; k++) {
      g->wall[0][1 + 4 * w + k] = FW_WALL_HP;
      g->wall[1][1 + 4 * w + k] = FW_WALL_HP;
    }
  }
}

void fw_new(fw_game_t *g, uint32_t seed)
{
  memset(g, 0, sizeof(*g));
  g->rng = seed ? seed : 0x2545F491u;
  g->lives = FW_LIVES;
  g->wave = 1;
  g->px = FW_W / 2;
  start_wave(g);
}

int fw_enemy_at(const fw_game_t *g, int x, int y)
{
  int dx = x - g->ox, dy = y - g->oy;
  if (dx < 0 || dy < 0 || (dx & 1) || (dy & 1)) return -1;
  int c = dx / 2, r = dy / 2;
  if (c >= FW_COLS || r >= FW_ROWS || !alive_rc(g, r, c)) return -1;
  return r < 2 ? r : 2;
}

int fw_alive(const fw_game_t *g)
{
  int n = 0;
  for (uint32_t a = g->alive; a; a &= a - 1u) n++;
  return n;
}

uint32_t fw_points(int kind)
{
  return kind == 0 ? 30u : kind == 1 ? 20u : 10u;
}

uint32_t fw_period_ms(const fw_game_t *g)
{
  int p = 1000 - 40 * (g->wave - 1) - 15 * (FW_ROWS * FW_COLS - fw_alive(g));
  return p < 600 ? 600u : (uint32_t)p;
}

bool fw_move(fw_game_t *g, int dx)
{
  int x = g->px + dx;
  if (g->over || x < 0 || x >= FW_W) return false;
  g->px = (int8_t)x;
  return true;
}

bool fw_fire(fw_game_t *g)
{
  if (g->over || g->shot.on) return false;
  g->shot.x = g->px;
  g->shot.y = FW_H - 2;
  g->shot.on = true;
  return true;
}

static bool wall_row(int y)
{
  return y == FW_WALL_Y || y == FW_WALL_Y + 1;
}

/* Kill the enemy at (x, y) if there is one. */
static bool kill_at(fw_game_t *g, int x, int y)
{
  int k = fw_enemy_at(g, x, y);
  if (k < 0) return false;
  int c = (x - g->ox) / 2, r = (y - g->oy) / 2;
  g->alive &= ~(1u << (r * FW_COLS + c));
  g->score += fw_points(k);
  g->last_kill = (uint8_t)(k + 1);
  g->kill_x = (int8_t)x;
  g->kill_y = (int8_t)y;
  return true;
}

/* The shot at its current cell: enemy, wall brick, bonus packet or a bug ends it. */
static void shot_hits(fw_game_t *g)
{
  int x = g->shot.x, y = g->shot.y;
  if (kill_at(g, x, y)) { g->shot.on = false; return; }
  if (wall_row(y) && g->wall[y - FW_WALL_Y][x]) {
    g->wall[y - FW_WALL_Y][x]--;
    g->shot.on = false;
    return;
  }
  if (g->bonus.on && y == g->bonus.y && x == g->bonus.x) {
    g->score += 50u * (1u + rnd(g) % 3u);
    g->bonus.on = false;
    g->shot.on = false;
    return;
  }
  for (int i = 0; i < FW_BOMBS; i++) {
    if (g->bomb[i].on && g->bomb[i].x == x && g->bomb[i].y == y) {
      g->bomb[i].on = false;
      g->shot.on = false;
      return;
    }
  }
}

static void lose_life(fw_game_t *g)
{
  for (int i = 0; i < FW_BOMBS; i++) g->bomb[i].on = false;
  g->hit = 2;
  if (g->lives) g->lives--;
  if (!g->lives) g->over = true;
}

static void move_shot(fw_game_t *g)
{
  for (int i = 0; i < FW_SHOT_SPEED && g->shot.on; i++) {
    g->shot.y--;
    if (g->shot.y < 0) { g->shot.on = false; break; }
    shot_hits(g);
  }
}

static void move_bombs(fw_game_t *g)
{
  for (int b = 0; b < FW_BOMBS; b++) {
    fw_obj_t *o = &g->bomb[b];
    for (int i = 0; i < FW_BOMB_SPEED && o->on; i++) {
      o->y++;
      if (o->y >= FW_H) { o->on = false; break; }
      if (g->shot.on && g->shot.x == o->x && g->shot.y == o->y) { o->on = false; g->shot.on = false; break; }
      if (wall_row(o->y) && g->wall[o->y - FW_WALL_Y][o->x]) {
        g->wall[o->y - FW_WALL_Y][o->x]--;
        o->on = false;
        break;
      }
      if (o->y == FW_H - 1 && o->x == g->px) {
        lose_life(g);
        return;                              /* all bugs are gone */
      }
    }
  }
}

/* A bug from the lowest enemy of a random column that still has enemies. */
static void drop_bomb(fw_game_t *g)
{
  int chance = 20 + 5 * g->wave;
  if (chance > 60) chance = 60;
  if ((int)(rnd(g) % 100u) >= chance) return;
  int slot = -1;
  for (int i = 0; i < FW_BOMBS; i++) if (!g->bomb[i].on) { slot = i; break; }
  if (slot < 0) return;
  int cols[FW_COLS], n = 0;
  for (int c = 0; c < FW_COLS; c++)
    for (int r = 0; r < FW_ROWS; r++)
      if (alive_rc(g, r, c)) { cols[n++] = c; break; }
  if (!n) return;
  int c = cols[rnd(g) % (uint32_t)n], low = 0;
  for (int r = 0; r < FW_ROWS; r++) if (alive_rc(g, r, c)) low = r;
  int x = g->ox + 2 * c, y = g->oy + 2 * low + 1;
  if (y >= FW_H) return;
  g->bomb[slot].x = (int8_t)x;
  g->bomb[slot].y = (int8_t)y;
  g->bomb[slot].on = true;
}

static void move_bonus(fw_game_t *g)
{
  if (g->bonus.on) {
    g->bonus.x = (int8_t)(g->bonus.x + g->bonus_dir);
    if (g->bonus.x < 0 || g->bonus.x >= FW_W) g->bonus.on = false;
    else if (g->shot.on && g->shot.x == g->bonus.x && g->shot.y == g->bonus.y) shot_hits(g);
  } else if (g->steps > 8u && rnd(g) % 100u < 4u) {
    g->bonus_dir = (rnd(g) & 1u) ? 1 : -1;
    g->bonus.x = g->bonus_dir > 0 ? 0 : FW_W - 1;
    g->bonus.y = 0;
    g->bonus.on = true;
  }
}

/* March one cell sideways, or one row down and turn at an edge. Enemies crush the walls they
 * reach; reaching the cannon row ends the game. */
static void march(fw_game_t *g)
{
  int cmin = FW_COLS, cmax = -1, rmax = -1;
  for (int r = 0; r < FW_ROWS; r++)
    for (int c = 0; c < FW_COLS; c++)
      if (alive_rc(g, r, c)) {
        if (c < cmin) cmin = c;
        if (c > cmax) cmax = c;
        if (r > rmax) rmax = r;
      }
  if (cmax < 0) return;
  int left = g->ox + 2 * cmin, right = g->ox + 2 * cmax;
  if ((g->dir > 0 && right + 1 >= FW_W) || (g->dir < 0 && left - 1 < 0)) {
    g->oy++;
    g->dir = (int8_t)-g->dir;
  } else {
    g->ox = (int8_t)(g->ox + g->dir);
  }
  for (int r = 0; r < FW_ROWS; r++)
    for (int c = 0; c < FW_COLS; c++)
      if (alive_rc(g, r, c)) {
        int x = g->ox + 2 * c, y = g->oy + 2 * r;
        if (wall_row(y)) g->wall[y - FW_WALL_Y][x] = 0;
      }
  if (g->shot.on) shot_hits(g);              /* an enemy stepped into the shot */
  if (g->oy + 2 * rmax >= FW_H - 1) g->over = true;
}

void fw_step(fw_game_t *g)
{
  if (g->over) return;
  g->steps++;
  g->last_kill = 0;
  if (g->hit) g->hit--;
  move_shot(g);
  move_bombs(g);
  if (g->over) return;
  move_bonus(g);
  if (fw_alive(g) == 0) {                    /* wave cleared: a bonus, a life, the next wave lower */
    g->score += 100u;
    if (g->lives < 5u) g->lives++;
    if (g->wave < 99u) g->wave++;
    start_wave(g);
    return;
  }
  if ((g->steps & 1u) == 0u) march(g);       /* every other step: one move per refresh is enough */
  if (!g->over && g->hit < 2u) drop_bomb(g);   /* no new bug in the step a life was lost */
}
