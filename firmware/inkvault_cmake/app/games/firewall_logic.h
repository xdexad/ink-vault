/* "firewall" game logic (no HAL, no drawing): a cannon at the bottom of a 16 x 24 grid
 * moves left / right and fires up at a formation of malware (4 rows x 6) that marches
 * sideways (every other step) and steps down at the edges,
 * dropping bugs. Four firewall walls (2 hits per
 * brick) give cover. One step per e-paper refresh, so everything moves in whole cells.
 * Host-tested in firmware/tests/host/test_firewall.c; drawn by firewall.c. */
#ifndef FIREWALL_LOGIC_H
#define FIREWALL_LOGIC_H

#include <stdbool.h>
#include <stdint.h>

#define FW_W          16          /* grid columns */
#define FW_H          24          /* grid rows; the cannon sits on the last row */
#define FW_ROWS       4           /* formation rows (kinds: 0 worm, 1 hook, 2-3 bug) */
#define FW_COLS       6           /* formation columns, 2 cells apart */
#define FW_BOMBS      3           /* bugs falling at once */
#define FW_WALL_Y     19          /* first of the two wall rows */
#define FW_WALL_HP    2
#define FW_LIVES      3
#define FW_SHOT_SPEED 8           /* rows per step */
#define FW_BOMB_SPEED 2

typedef struct {
  int8_t x, y;
  bool on;
} fw_obj_t;

typedef struct {
  uint32_t alive;                  /* bit r * FW_COLS + c */
  int8_t ox, oy, dir;              /* formation origin (top-left enemy), march direction */
  int8_t px;                       /* cannon column */
  fw_obj_t shot;                   /* one shot at a time */
  fw_obj_t bomb[FW_BOMBS];
  fw_obj_t bonus;                  /* a packet crossing the top row */
  int8_t bonus_dir;
  uint8_t wall[2][FW_W];           /* hit points of the wall bricks (rows FW_WALL_Y, +1) */
  uint32_t rng;                    /* xorshift32 state, never 0 */
  uint32_t score;
  uint32_t steps;
  uint8_t lives, wave;
  uint8_t hit;                     /* steps left of the "hit" mark after losing a life */
  uint8_t last_kill;               /* kind + 1 of the enemy the last step destroyed (0 = none) */
  int8_t kill_x, kill_y;           /* where it was (a burst is drawn there for one step) */
  bool over;
} fw_game_t;

/* New game, wave 1; seed from the TRNG (0 is replaced by a constant). */
void fw_new(fw_game_t *g, uint32_t seed);
/* Move the cannon by dx (-1 / +1); false at the edge or game over. */
bool fw_move(fw_game_t *g, int dx);
/* Fire if no shot is in the air; false otherwise. The shot starts just above the cannon. */
bool fw_fire(fw_game_t *g);
/* One game step: shot, bugs, bonus packet, formation march, waves, game over. */
void fw_step(fw_game_t *g);
/* Enemy kind (0..FW_ROWS-1) at cell (x, y), or -1. */
int fw_enemy_at(const fw_game_t *g, int x, int y);
/* Number of enemies left in the wave. */
int fw_alive(const fw_game_t *g);
/* Step period for the current wave and enemies left, ms (e-paper: never below 600). */
uint32_t fw_period_ms(const fw_game_t *g);
/* Points for destroying an enemy of this kind. */
uint32_t fw_points(int kind);

#endif /* FIREWALL_LOGIC_H */
