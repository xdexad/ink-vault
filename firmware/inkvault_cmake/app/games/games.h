/* Game screen dispatcher (INKVAULT_GAMES): the games share the UI_GAME screen; the one that
 * was opened last gets its render / event / tick calls. Nothing is stored in flash. */
#ifndef GAMES_H
#define GAMES_H

#include <stdbool.h>

#include "buttons.h"

typedef enum { GAME_NONE = 0, GAME_STACK, GAME_FIREWALL, GAME_DEFRAG, GAME_WORM, GAME_PACKER } game_id_t;

void games_set(game_id_t id);             /* called by a game when it opens */
void games_render(bool full);
void games_event(const button_evt_t *e);
void games_tick(void);
void games_stop(void);                    /* end every game (lock) */

#endif /* GAMES_H */
