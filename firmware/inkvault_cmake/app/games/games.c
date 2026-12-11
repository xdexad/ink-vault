/* Game screen dispatcher, see games.h. */
#include "games.h"

#include "defrag.h"
#include "firewall.h"
#include "tetris.h"
#include "ui.h"
#include "ui_internal.h"
#include "worm.h"

static game_id_t active;

void games_set(game_id_t id)
{
  active = id;
}

void games_render(bool full)
{
  switch (active) {
    case GAME_TETRIS:   tetris_render(full); break;
    case GAME_FIREWALL: firewall_render(full); break;
    case GAME_DEFRAG:   defrag_render(full); break;
    case GAME_WORM:     worm_render(full); break;
    default:            break;
  }
}

void games_event(const button_evt_t *e)
{
  switch (active) {
    case GAME_TETRIS:   tetris_event(e); break;
    case GAME_FIREWALL: firewall_event(e); break;
    case GAME_DEFRAG:   defrag_event(e); break;
    case GAME_WORM:     worm_event(e); break;
    default:            ui_menu_open(); break;
  }
}

void games_tick(void)
{
  switch (active) {
    case GAME_TETRIS:   tetris_tick(); break;
    case GAME_FIREWALL: firewall_tick(); break;
    case GAME_DEFRAG:   defrag_tick(); break;
    case GAME_WORM:     worm_tick(); break;
    default:
      if (ui_current() == UI_GAME) ui_menu_open();
      break;
  }
}

void games_stop(void)
{
  tetris_stop();
  firewall_stop();
  defrag_stop();
  worm_stop();
}
