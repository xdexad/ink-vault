/* "worm" game logic (no HAL, no drawing): a worm crawls through a 16 x 24 grid of memory cells,
 * eats data packets and grows by one cell per packet. It dies on the grid edge, on its own body
 * or on a firewall cell. The worm turns left or right relative to its heading; a second turn
 * pressed before the next step waits for the step after it. Every WM_LEVEL_PACKETS packets the
 * level rises: more points per packet, a slightly shorter step, and one more firewall cell (never
 * next to another one, so firewall cells alone never close off a part of the grid).
 * One step per e-paper refresh. Host-tested in firmware/tests/host/test_worm.c; drawn by worm.c. */
#ifndef WORM_LOGIC_H
#define WORM_LOGIC_H

#include <stdbool.h>
#include <stdint.h>

#define WM_W             16       /* grid columns */
#define WM_H             24       /* grid rows */
#define WM_CELLS         (WM_W * WM_H)
#define WM_START_LEN     3
#define WM_START_X       7        /* head at the start, heading up; the body below it */
#define WM_START_Y       18
#define WM_LEVEL_PACKETS 5        /* packets per level */
#define WM_WALLS_MAX     10       /* firewall cells at most (one per level from level 2) */

enum { WM_UP = 0, WM_RIGHT, WM_DOWN, WM_LEFT };                         /* headings */
enum { WM_EMPTY = 0, WM_BODY, WM_WALL, WM_HEAD, WM_PACKET };            /* cell kinds */

typedef struct {
  uint16_t body[WM_CELLS];         /* ring of cells (y * WM_W + x); body[head] is the head */
  uint16_t head;                   /* index of the head in body[] */
  uint16_t len;                    /* segments, head included */
  uint8_t cell[WM_H][WM_W];        /* WM_EMPTY, WM_BODY (head included) or WM_WALL */
  int8_t px, py;                   /* the packet, -1 none */
  uint8_t dir;                     /* heading of the next step */
  uint8_t moved;                   /* heading of the last step */
  int8_t queued;                   /* a turn waiting for the step after the next: -1 / +1, 0 none */
  uint8_t grow;                    /* segments still to grow */
  uint8_t level, walls;
  uint16_t eaten;                  /* packets eaten */
  uint8_t ate;                     /* 1 right after a packet was eaten (drawn for one step) */
  int8_t crash_x, crash_y;         /* the cell the worm crashed into, -1 the grid edge */
  uint32_t rng;                    /* xorshift32 state, never 0 */
  uint32_t score;
  uint32_t steps;
  bool over;
} wm_game_t;

/* New game, level 1; seed from the TRNG (0 is replaced by a constant). */
void wm_new(wm_game_t *g, uint32_t seed);
/* Turn left (-1) or right (+1) relative to the heading. The first turn between two steps
 * changes the next step at once, a second one waits for the step after it; false if a turn is
 * already waiting, on any other value, or after game over. */
bool wm_turn(wm_game_t *g, int turn);
/* One game step: move, eat, grow, collisions, levels, firewall cells, game over. */
void wm_step(wm_game_t *g);
/* What is at cell (x, y): WM_EMPTY, WM_HEAD, WM_BODY, WM_WALL or WM_PACKET (WM_WALL outside). */
int wm_at(const wm_game_t *g, int x, int y);
/* Cell of segment i (0 = head, len - 1 = tail). */
void wm_segment(const wm_game_t *g, int i, int *x, int *y);
/* Step period for the current level, ms (e-paper: never below 600). */
uint32_t wm_period_ms(const wm_game_t *g);
/* Points for a packet at the current level. */
uint32_t wm_points(const wm_game_t *g);
/* Heading name: "up", "right", "down", "left". */
const char *wm_heading_name(int dir);

#endif /* WORM_LOGIC_H */
