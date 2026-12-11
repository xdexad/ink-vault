/* "defrag" game logic, see defrag_logic.h. */
#include "defrag_logic.h"

#include <string.h>

/* Block layouts, top row first: '2' two hits, '1' one hit, 'X' bad sector, '.' empty.
 * Bad sectors appear from level 2 and never wall a breakable block in completely. */
static const char *const LAYOUT[DF_LEVELS][DF_ROWS] = {
  { "........", "22222222", "11111111", "11111111", "........" },
  { "2.2..2.2", "11111111", "1X1111X1", "11111111", "........" },
  { "22.22.22", "1.1111.1", "11X11X11", "1.1..1.1", "11111111" },
};

static uint32_t rnd(df_game_t *g)
{
  uint32_t x = g->rng;
  x ^= x << 13;
  x ^= x >> 17;
  x ^= x << 5;
  g->rng = x;
  return x;
}

static void rest_ball(df_game_t *g)
{
  g->stuck = true;
  g->bx = (int8_t)(g->px + DF_PAD / 2 - 1);
  g->by = DF_H - 2;
  g->dx = 1;
  g->dy = -1;
}

static void load_level(df_game_t *g)
{
  const char *const *l = LAYOUT[(g->level - 1u) % DF_LEVELS];
  for (int r = 0; r < DF_ROWS; r++)
    for (int c = 0; c < DF_COLS; c++) {
      char ch = l[r][c];
      g->block[r][c] = ch == '2' ? 2u : ch == '1' ? 1u : ch == 'X' ? DF_BAD : 0u;
    }
  g->px = (DF_W - DF_PAD) / 2;
  g->idle = 0;
  rest_ball(g);
}

void df_new(df_game_t *g, uint32_t seed)
{
  memset(g, 0, sizeof(*g));
  g->rng = seed ? seed : 0x2545F491u;
  g->lives = DF_LIVES;
  g->level = 1;
  g->hit_x = g->hit_y = -1;
  load_level(g);
}

unsigned df_block_at(const df_game_t *g, int x, int y)
{
  int r = y - DF_TOP;
  if (x < 0 || x >= DF_W || r < 0 || r >= DF_ROWS) return 0;
  return g->block[r][x / 2];
}

int df_left(const df_game_t *g)
{
  int n = 0;
  for (int r = 0; r < DF_ROWS; r++)
    for (int c = 0; c < DF_COLS; c++) n += g->block[r][c] != 0u && g->block[r][c] != DF_BAD;
  return n;
}

uint32_t df_period_ms(const df_game_t *g)
{
  int p = 800 - 50 * (g->level - 1);
  return p < 600 ? 600u : (uint32_t)p;
}

bool df_move(df_game_t *g, int dir)
{
  if (g->over || (dir != -1 && dir != 1)) return false;
  int x = g->px + dir * DF_PAD_STEP;
  if (x < 0) x = 0;
  if (x > DF_W - DF_PAD) x = DF_W - DF_PAD;
  if (x == g->px) return false;
  g->px = (int8_t)x;
  g->last_move = (int8_t)dir;
  if (g->stuck) rest_ball(g);
  return true;
}

bool df_launch(df_game_t *g)
{
  if (g->over || !g->stuck) return false;
  g->stuck = false;
  g->dy = -1;
  g->dx = g->last_move ? g->last_move : ((rnd(g) & 1u) ? 1 : -1);
  g->idle = 0;
  return true;
}

/* The ball runs into the block at (x, y): a hit (true, it bounces) or nothing there. */
static bool hit(df_game_t *g, int x, int y)
{
  unsigned b = df_block_at(g, x, y);
  if (!b) return false;
  if (b != DF_BAD) {
    uint8_t *p = &g->block[y - DF_TOP][x / 2];
    (*p)--;
    g->score += *p ? 5u : 10u * (uint32_t)(DF_ROWS - (y - DF_TOP));
    g->hit_x = (int8_t)x;
    g->hit_y = (int8_t)y;
    g->idle = 0;
  }
  return true;
}

bool df_ball_cell(df_game_t *g)
{
  if (g->bx + g->dx < 0 || g->bx + g->dx >= DF_W) g->dx = (int8_t)-g->dx;
  if (g->by + g->dy < 0) g->dy = 1;
  if (g->dy > 0 && g->by + 1 >= DF_H - 1) {            /* at the head's row */
    int nx = g->bx + g->dx, rel = nx - g->px;
    if (rel < -1 || rel > DF_PAD) return false;        /* missed (one cell of corner forgiveness) */
    g->dy = -1;
    if (g->last_move) g->dx = g->last_move;            /* the head's move gives the ball its way */
    else if (rel <= 0) g->dx = -1;                     /* edges send it sideways, the middle straight up */
    else if (rel >= DF_PAD - 1) g->dx = 1;
    else g->dx = 0;
    if (++g->idle >= 8u && !g->last_move) {            /* a loop without hits: a random way out */
      g->dx = (int8_t)((int)(rnd(g) % 3u) - 1);
      g->idle = 0;
    }
    if (g->bx + g->dx < 0 || g->bx + g->dx >= DF_W) g->dx = (int8_t)-g->dx;
    return true;
  }
  bool h = g->dx != 0 && hit(g, g->bx + g->dx, g->by), v = hit(g, g->bx, g->by + g->dy);
  if (h) g->dx = (int8_t)-g->dx;
  if (v) g->dy = (int8_t)-g->dy;
  if (h || v) return true;
  if (g->dx != 0 && hit(g, g->bx + g->dx, g->by + g->dy)) {   /* a block corner: straight back */
    g->dx = (int8_t)-g->dx;
    g->dy = (int8_t)-g->dy;
    return true;
  }
  g->bx = (int8_t)(g->bx + g->dx);
  g->by = (int8_t)(g->by + g->dy);
  return true;
}

void df_step(df_game_t *g)
{
  g->hit_x = g->hit_y = -1;
  if (g->lost) g->lost--;
  if (g->over) return;
  g->steps++;
  if (!g->stuck) {
    for (int i = 0; i < DF_SPEED; i++) {
      if (!df_ball_cell(g)) {
        g->lost = 2;
        if (--g->lives == 0u) {
          g->over = true;
          g->stuck = false;
        } else {
          rest_ball(g);
        }
        break;
      }
      if (df_left(g) == 0) {
        g->score += 100u * g->level;
        g->level++;
        load_level(g);
        break;
      }
    }
  }
  g->last_move = 0;
}
