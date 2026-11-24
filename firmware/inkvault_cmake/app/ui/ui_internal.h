/* Shared state of the UI modules (ui.c, ui_pin.c, ui_vault.c). */
#ifndef UI_INTERNAL_H
#define UI_INTERNAL_H

#include <stdbool.h>
#include <stdint.h>

#include "buttons.h"
#include "ui_draw.h"

typedef enum {
  UI_BOOT = 0,
  UI_LOCK,
  UI_NOVAULT,
  UI_PIN,
  UI_DENIED,
  UI_WIPED,
  UI_LIST,
  UI_ENTRY,
  UI_TOTP,
  UI_CONFIRM,
  UI_MESSAGE,
  UI_MENU,
  UI_GEN,
  UI_GENOPT,
  UI_SCREEN_COUNT,
} ui_screen_t;

typedef enum { PIN_UNLOCK, PIN_CREATE1, PIN_CREATE2 } ui_pin_mode_t;

/* Button positions as quadrant indices (reading order of the 2x2 block). */
#define UI_Q_B1 0   /* upper left  */
#define UI_Q_B4 1   /* upper right */
#define UI_Q_B2 2   /* lower left  */
#define UI_Q_B3 3   /* lower right */
int ui_button_quad(uint8_t button);

/* Change screen; full = show it with a FULL refresh (red accents). */
void ui_go(ui_screen_t s, bool full);
void ui_redraw(void);
ui_screen_t ui_current(void);
uint32_t ui_now_unix(bool *valid);   /* RTC, UTC */
bool ui_is_geek(void);

/* Message screen: up to 3 lines, then go to next (after ms, or B4). */
void ui_message(const char *title, const char *l1, const char *l2, const char *l3, ui_screen_t next,
                uint32_t ms);

/* ui_pin.c */
void ui_pin_start(ui_pin_mode_t mode, ui_screen_t after_unlock);
void ui_pin_render(bool full);
void ui_pin_event(const button_evt_t *e);
void ui_pin_debug_grid(char out[17]);

/* ui_vault.c */
void ui_vault_on_unlock(void);       /* build the entry cache */
void ui_vault_on_lock(void);         /* wipe the cache */
void ui_vault_open_totp(void);
void ui_vault_render(ui_screen_t s, bool full);
void ui_vault_event(ui_screen_t s, const button_evt_t *e);
void ui_vault_tick(ui_screen_t s);
void ui_vault_mark_dirty(void);
void ui_vault_open_entry(uint16_t id);   /* FULL refresh */

/* ui_menu.c */
void ui_menu_open(void);
void ui_menu_render(bool full);
void ui_menu_event(const button_evt_t *e);

/* ui_gen.c */
void ui_gen_open(void);
void ui_gen_wipe(void);
void ui_gen_render(ui_screen_t s, bool full);
void ui_gen_event(ui_screen_t s, const button_evt_t *e);

#endif /* UI_INTERNAL_H */
