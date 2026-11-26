/* InkVault user interface: screens driven by the four buttons, drawn with
 * the InkVault e-paper design system. */
#ifndef UI_H
#define UI_H

#include <stdbool.h>
#include <stdint.h>

#include "buttons.h"
#include "pwgen.h"

void ui_init(bool crypto_ok);
/* Button gesture from the input engine. */
void ui_event(const button_evt_t *e);
/* Timers: boot screen, clock, TOTP countdown, auto-lock. Main loop. */
void ui_tick(void);

/* Settings: changes from here are stored at once (when a vault exists). */
void ui_set_geek(bool geek);
bool ui_geek(void);
bool ui_set_tz(int16_t minutes);          /* -720..+840, multiple of 15 */
int16_t ui_tz(void);
void ui_set_autolock(uint16_t seconds);   /* rounded down to 0/30/60/120/300/600 */
uint16_t ui_autolock(void);
void ui_set_leds(bool on);
bool ui_leds(void);
/* Console: go to sleep (Standby) as soon as allowed, without the timeout. */
void ui_sleep_now(void);
uint16_t ui_sleep_timeout(void);          /* seconds, 0 = off */
void ui_set_sleep(uint16_t seconds);      /* rounded down to 0/60/120/300/600 */
/* Lock now (wipes the key, shows the lock screen). */
void ui_lock(void);
/* Name of the current screen (console). */
const char *ui_screen_name(void);
/* Open an entry by id (unlocked only; FULL refresh). */
bool ui_open_entry(uint16_t id);
/* Re-read the entry list (after console changes). */
void ui_refresh_entries(void);
/* Open the backup words setup (unlocked only). */
bool ui_open_backup(void);
/* Password generator options (shared by the generator screen and the console). */
void ui_gen_get_options(pwgen_opts_t *o);
bool ui_gen_set_options(const pwgen_opts_t *o);

/* Vix animation of the current screen: play n loops, freeze on a step
 * (frame captures), print the state. False = none on this screen. */
bool ui_anim_play(uint8_t loops);
bool ui_anim_freeze(int step);
void ui_anim_status(void);

/* Companion requests (ui_link.c), used by app/link/link_vault.c.
 * ask: show the request (head + 5 short lines); false if the current screen
 * must not be interrupted (PIN entry, typing, generator, ...).
 * answer: 0 waiting, 1 allowed (hold B4), -1 refused / screen left / none.
 * done: close the request screen, optionally with a short message; to_list
 * returns to the entry list instead of the interrupted screen. */
bool ui_link_ask(const char *head, const char *const lines[5]);
int ui_link_answer(void);
void ui_link_done(const char *msg1, const char *msg2, bool to_list);
/* Restore: switch the (allowed) request screen to entering the six backup
 * words; retry = the last words did not match. result: 0 entering, 1 done
 * (word numbers copied out and wiped on the screen), -1 cancelled / left. */
void ui_link_words(bool retry);
int ui_link_words_result(uint16_t idx[6]);
/* Restore: progress of the key derivation on the request screen. */
void ui_link_progress(const char *what, uint8_t percent);
/* Short message after a companion transfer (backup sent, restored); the
 * entry list is re-read. Ignored while something is being entered. */
void ui_link_notice(const char *m1, const char *m2);

/* Development: current Grid PIN layout (same as on screen), "" if not on the PIN screen. */
void ui_debug_grid(char out[17]);

#endif /* UI_H */
