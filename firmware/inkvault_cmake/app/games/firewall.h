/* "firewall" game screen (INKVAULT_GAMES, default OFF): defend the vault against a
 * marching formation of malware. Just for fun: nothing stored in flash, best score in RAM
 * only. Only from the unlocked main menu (or the console). Any lock, idle screen or companion
 * request leaves the screen and ends the game at once (firewall_tick notices the change).
 *
 * Portrait 128 x 296: a 16 x 24 grid of 8 px cells under the status bar, wave and lives
 * below it, soft keys B1 pause, B2 left, B3 right (hold to repeat), B4 fire; chord B2+B3
 * quits; game over: B4 again, B2 quit. One step every 0.6-1.0 s (the e-paper needs about
 * 0.8 s per partial refresh). Logic in firewall_logic.c. */
#ifndef FIREWALL_H
#define FIREWALL_H

#include <stdbool.h>

#include "buttons.h"

void firewall_open(void);                   /* new game, show the screen */
void firewall_render(bool full);
void firewall_event(const button_evt_t *e);
void firewall_tick(void);                   /* game steps; ends the game when the screen changed */
void firewall_stop(void);                   /* end and forget the game (lock) */
void firewall_cmd(int argc, char **argv);   /* console: firewall [start|state|quit] */

#endif /* FIREWALL_H */
