/* Falling-blocks game screen (INKVAULT_GAMES, default OFF): just for fun, nothing
 * stored in flash, score on screen only. Only from the unlocked main menu (or the
 * console). Any lock, idle screen or companion request leaves the screen and ends
 * the game at once (tetris_tick notices the screen change).
 *
 * Portrait 128 x 296: the 10 x 20 well with 10 px cells on the left, next piece /
 * lines / level on the right, soft keys B1 drop, B2 left, B3 right,
 * B4 turn, chord B2+B3 quits; game over: B4 again, B2 quit. Gravity 1.0 s (0.6 s at level 8+): the e-paper needs ~0.8 s per
 * partial refresh. Hooks: UI_GAME screen in ui_internal.h /
 * ui.c (render, event, tick), interruptible for link requests, menu item, console. */
#ifndef TETRIS_H
#define TETRIS_H

#include <stdbool.h>

#include "buttons.h"

void tetris_open(void);                     /* new game, show the screen */
void tetris_render(bool full);
void tetris_event(const button_evt_t *e);
void tetris_tick(void);                     /* gravity; ends the game when the screen changed */
void tetris_stop(void);                     /* end and forget the game (lock) */
void tetris_cmd(int argc, char **argv);     /* console: tetris [start|state|quit] */

#endif /* TETRIS_H */
