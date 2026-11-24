/* InkVault user interface: screens driven by the four buttons, drawn with
 * the InkVault e-paper design system. */
#ifndef UI_H
#define UI_H

#include <stdbool.h>
#include <stdint.h>

#include "buttons.h"

void ui_init(bool crypto_ok);
/* Button gesture from the input engine. */
void ui_event(const button_evt_t *e);
/* Timers: boot screen, clock, TOTP countdown, auto-lock. Main loop. */
void ui_tick(void);

void ui_set_geek(bool geek);
bool ui_geek(void);
void ui_set_tz(int16_t minutes);
int16_t ui_tz(void);
void ui_set_autolock(uint16_t seconds);
/* Lock now (wipes the key, shows the lock screen). */
void ui_lock(void);
/* Name of the current screen (console). */
const char *ui_screen_name(void);
/* Re-read the entry list (after console changes). */
void ui_refresh_entries(void);
/* Development: current Grid PIN layout (same as on screen), "" if not on the PIN screen. */
void ui_debug_grid(char out[17]);

#endif /* UI_H */
