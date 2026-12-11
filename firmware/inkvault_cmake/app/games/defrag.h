/* "defrag" game screen (INKVAULT_GAMES, default OFF): a read head bounces a ball into rows of
 * fragmented blocks until the disk is clean. Just for fun: nothing stored in flash, best score
 * in RAM only. Only from the unlocked main menu (or the console). Any lock, idle screen or
 * companion request leaves the screen and ends the game at once (defrag_tick notices the change).
 *
 * Portrait 128 x 296: a 16 x 24 grid of 8 px cells under the status bar, level, balls and
 * blocks below it, soft keys B1 pause, B2 left, B3 right (hold to repeat), B4 launch; chord
 * B2+B3 quits; game over: B4 again, B2 quit. One step every 0.6-0.8 s (the e-paper needs about
 * 0.8 s per partial refresh). Logic in defrag_logic.c. */
#ifndef DEFRAG_H
#define DEFRAG_H

#include <stdbool.h>

#include "buttons.h"

void defrag_open(void);                     /* new game, show the screen */
void defrag_render(bool full);
void defrag_event(const button_evt_t *e);
void defrag_tick(void);                     /* game steps; ends the game when the screen changed */
void defrag_stop(void);                     /* end and forget the game (lock) */
void defrag_cmd(int argc, char **argv);     /* console: defrag [start|state|quit] */

#endif /* DEFRAG_H */
