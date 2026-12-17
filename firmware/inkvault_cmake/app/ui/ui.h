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
/* e-paper full-refresh mode (SETTINGS_FULL_RARE / NORMAL / OFF), stored. */
bool ui_set_full_refresh(uint8_t mode);
uint8_t ui_full_refresh(void);
bool ui_leds(void);
/* Console: go to sleep (Standby) as soon as allowed, without the timeout. */
void ui_sleep_now(void);
/* Same, and the RTC wake-up timer wakes the device `seconds` after Standby begins. */
void ui_sleep_now_wake(uint32_t seconds);
uint16_t ui_sleep_timeout(void);          /* seconds, 0 = off */
void ui_set_sleep(uint16_t seconds);      /* rounded down to 0/60/120/300/600 */
void ui_idle_now(void);                   /* idle screen at the next tick (console test) */
uint16_t ui_idle_timeout(void);           /* idle screen, seconds, 0 = off */
void ui_set_idle(uint16_t seconds);       /* rounded down to 0/60/120/300/600 */
void ui_set_usb_lock(bool on);            /* lock when the USB host goes away */
bool ui_usb_lock(void);
void ui_set_host_info(bool on);           /* host status on the idle screen */
bool ui_host_info(void);
void ui_set_host_text(bool on);           /* computer text: the paired computer's status page (weaker: hold) */
bool ui_host_text(void);
bool ui_set_clean_time(uint16_t minutes);   /* SCREEN CLEAN run time: one of settings_clean_min[] */
uint16_t ui_clean_time(void);
/* HOST_PAGE accepted by link_vault.c (ui_hostpage.c); dropped on lock. */
#include "host_page.h"
void ui_host_page(const host_page_t *p);
void ui_host_page_clear(void);
/* Vix at the screen's edges on the idle screen (ui_peek.c): kind 0 right, 1 left, 2 top, -1 any. */
bool ui_peek_now(int kind);
/* Vix by the time of day and the season (ui_vix.c): force them for a demo (names, or "auto"), and the state. */
void ui_vix_force(const char *a, const char *b);
void ui_vix_info(char *out, unsigned max);
/* Poke Vix (B1 on the idle screen, geek theme); false on another screen. Force a mood for a demo ("auto" ends it). */
bool ui_vix_poke(void);
/* The link: a computer the device does not know asked for it (Vix looks alarmed for the session). */
void ui_vix_stranger(void);
/* Console demo of a full-screen moment: "foxfire" (after a backup) or "scared" (after a tamper event). */
bool ui_vix_scene(const char *name);
/* The screen changes only on a key or once a minute (idle, lock, list, menu): the chip may sleep in Stop. */
bool ui_static(void);
bool ui_vix_mood_force(const char *name);
/* Focus timer (ui_focus.c), for the console. */
void ui_focus_start(void);
void ui_focus_pause(bool pause);
void ui_focus_skip(void);
void ui_focus_stop(void);
bool ui_focus_set(unsigned work, unsigned brk, unsigned lng);   /* only while no part runs */
void ui_focus_fast(bool on);                                     /* a minute lasts 5 s (demo); only while ready */
void ui_focus_info(char *out, unsigned max);
bool ui_focus_open_menu(void);                                   /* only while unlocked */
void ui_peek_info(char *out, unsigned max);
bool ui_host_page_active(void);           /* the idle screen shows it now (fresh, unlocked, both settings on) */
void ui_host_page_info(bool *have, uint8_t *gauges, uint32_t *age_ms, bool *note, uint8_t *page, uint8_t *pages);
void ui_set_sort_az(bool on);             /* entry list in A-Z title order */
bool ui_sort_az(void);
void ui_set_dark(bool on);                /* dark theme (white on black) */
bool ui_dark(void);
/* Entry list in the on-screen order (console `ui list`): ids of the first `max` rows, total returned;
 * the title of row i (shown on the screen anyway, never a secret) and the selected row. */
uint16_t ui_vault_list(uint16_t *ids, uint16_t max);
bool ui_vault_list_pinned(uint16_t i);   /* row i (on-screen order) is pinned */
const char *ui_vault_list_title(uint16_t i);
uint16_t ui_vault_list_sel(void);
/* Console: the longest list-rebuild slice since the last call, the last whole rebuild (start to sorted), its
 * slices, entries. A rebuild runs in slices of a few ms from the main loop; the screen waits for it. */
void ui_vault_build_stats(uint32_t *max_slice_us, uint32_t *last_build_us, uint32_t *slices, uint16_t *count);
void ui_host_status(uint8_t cpu, uint8_t ram, uint8_t code);   /* from HOST_STATUS (0 = no code) */
bool ui_show_qr(uint16_t id);             /* the entry's site URL as a QR code (console test) */
bool ui_host_numbers(uint8_t *cpu, uint8_t *ram);   /* fresh host CPU / RAM for the list status bar */
/* Lock now (wipes the key, shows the lock screen). */
void ui_lock(void);
/* Console test: lock and draw the firmware update screen without restarting into the bootloader (a key leaves). */
void ui_update_show(void);
/* Lock on a supply drop: as ui_lock(), but nothing is written to flash. */
void ui_lock_power(void);
/* Name of the current screen (console). */
const char *ui_screen_name(void);
/* Console: the slowest frame drawn on each screen since boot. */
void ui_print_draw_times(void);
/* Open an entry by id (unlocked only; FULL refresh). */
bool ui_open_entry(uint16_t id);
/* Menu "drive files" (the file manager, ui_drive.c): open it; its state for the console. */
bool ui_open_drive(void);
void ui_drive_state(char *out, unsigned max);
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
/* The backup went to the computer: a short notice (geek theme: Vix's fox-fire, FULL refresh). */
void ui_link_notice_backup(void);
/* FILL screens (app/link/link_fill.c). fill_ask: request / entry pick
 * (n > 1: B2 next, B3 prev) / fill form, with the site, candidate titles + user
 * names, the field types and the link state ("PLAIN" / "SECURE 48"); choice: the
 * selected candidate. blocked / no_entry: refusals the owner acknowledges (any
 * key). fill: typing progress (bit i of done = field i typed, typing = the field
 * being typed or -1), B1 stops it; stopped: B1 pressed or the screen left.
 * fill_done: the fill ended (why, typed fields, a field stopped inside with its
 * character counts) — closes itself after 8 s. pair: the SAS for link pairing.
 * tick: countdown redraws (from ui_tick). */
bool ui_link_fill_ask(bool form, const char *site, const char *const *titles, const char *const *users, uint8_t n,
                      const uint8_t *types, uint8_t ntypes, const char *link);
uint8_t ui_link_choice(void);
bool ui_link_blocked(const char *looks, const char *site);
bool ui_link_no_entry(const char *site, bool profile);
void ui_link_fill(const char *site, const char *entry, const uint8_t *types, uint8_t n, uint32_t done, int8_t typing);
bool ui_link_stopped(void);
void ui_link_fill_done(const char *why, uint32_t done, int8_t partial, uint16_t chars_typed, uint16_t chars_total);
bool ui_link_pair(const char *sas);
void ui_link_tick(void);
/* Flow grant: flow(max_steps, ttl_s) before fill_ask (0 = an ordinary fill); fill_step: the step strip
 * on the typing screen; moved: the sign-in moved to another host, a new confirmation is needed. */
void ui_link_flow(uint8_t max_steps, uint8_t ttl_s);
void ui_link_fill_step(uint8_t step, uint8_t max_steps);
bool ui_link_moved(const char *from, const char *to);
/* Change password: ask whether the site accepted the new password; answer +1 save, -1 keep old, 0 waiting,
 * -2 the screen is gone (locked) — then nothing is decided, the pending password stays in the entry. */
bool ui_link_newpw(const char *site, const char *entry);
/* Change password, set before ui_link_fill_ask: 0 login, 1 change password, 2 change with the same pending password. */
void ui_link_fill_change(uint8_t change);
void ui_link_fill_card(bool card);        /* the next fill ask is a card request */
int ui_link_newpw_answer(void);
void ui_link_newpw_close(const char *m1, const char *m2);
/* Close the request screen with a three-line message (fill summary). */
void ui_link_done3(const char *m1, const char *m2, const char *m3, bool to_list);
/* Status-bar mark: 0 no agent, 1 agent on the plain link, 2 encrypted (paired). */
void ui_set_agent(uint8_t level);

/* Development: current Grid PIN layout (same as on screen), "" if not on the PIN screen. */
void ui_debug_grid(char out[17]);

/* "24 entries, 3% full": backup-able entries and the live share of the flash store (About). */
void ui_storage_str(char *out, unsigned size);

#endif /* UI_H */
