/* "worm" game screen (INKVAULT_GAMES, default OFF): a worm crawls through memory, eats data
 * packets and grows; it dies on the edge, on itself or on a firewall cell. Just for fun: nothing
 * stored in flash, best score in RAM only. Only from the unlocked main menu (or the console). Any
 * lock, idle screen or companion request leaves the screen and ends the game at once (worm_tick
 * notices the change).
 *
 * Portrait 128 x 296: a 16 x 24 grid of 8 px cells under the status bar, level and length below
 * it, soft keys B1 pause, B2 turn left, B3 turn right (relative to the heading); chord B2+B3
 * quits; game over: B4 again, B2 quit. One step every 0.6-0.8 s (the e-paper needs about 0.8 s
 * per partial refresh). Logic in worm_logic.c. */
#ifndef WORM_H
#define WORM_H

#include <stdbool.h>

#include "buttons.h"

void worm_open(void);                       /* new game, show the screen */
void worm_render(bool full);
void worm_event(const button_evt_t *e);
void worm_tick(void);                       /* game steps; ends the game when the screen changed */
void worm_stop(void);                       /* end and forget the game (lock) */
void worm_cmd(int argc, char **argv);       /* console: worm [start|state|quit] */

#endif /* WORM_H */
