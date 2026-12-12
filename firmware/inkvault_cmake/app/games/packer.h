/* "packer" game screen (INKVAULT_GAMES, default OFF): push data blocks around a 4 x 4 grid; two
 * equal blocks that meet pack into one twice the size (1K + 1K = 2K ... 1M + 1M = 2M, the goal).
 * Just for fun: nothing stored in flash, best score in RAM only. Only from the unlocked main menu
 * (or the console). Any lock, idle screen or companion request leaves the screen and ends the
 * game at once (packer_tick notices the change).
 *
 * Portrait 128 x 296: goal and biggest block under the status bar, the grid of 28 x 36 px block
 * cells, moves and best score below it. Soft keys: top row B1 up / B4 down, bottom row B2 left /
 * B3 right (as the side moves of the other games); chord B2+B3 quits; game over: B4 again,
 * B2 quit. No timer: the screen is drawn again only after a push that changed the grid.
 * Logic in packer_logic.c. */
#ifndef PACKER_H
#define PACKER_H

#include <stdbool.h>

#include "buttons.h"

void packer_open(void);                     /* new game, show the screen */
void packer_render(bool full);
void packer_event(const button_evt_t *e);
void packer_tick(void);                     /* ends the game when the screen changed */
void packer_stop(void);                     /* end and forget the game (lock) */
void packer_cmd(int argc, char **argv);     /* console: packer [start|state|quit] */

#endif /* PACKER_H */
