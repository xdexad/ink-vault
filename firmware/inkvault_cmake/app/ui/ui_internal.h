/* Shared state of the UI modules (ui.c, ui_pin.c, ui_vault.c). */
#ifndef UI_INTERNAL_H
#define UI_INTERNAL_H

#include <stdbool.h>
#include <stdint.h>

#include "buttons.h"
#include "settings.h"
#include "ui_draw.h"
#include "kband.h"
#include "rtc_clock.h"

/* While the kernel waits for a confirmation it writes its own band over the top KBAND_ROWS rows of
 * every refresh (kband.h); screens that arm it start their content at UI_BAND_TOP. */
#define UI_BAND_TOP ((int)KBAND_ROWS + 4)
bool ui_band(void);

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
  UI_SETTINGS,
  UI_SLEEP,
  UI_ABOUT,
  UI_LINK,                 /* companion request (ui_link.c) */
  UI_BACKUP,               /* backup words setup (ui_backup.c) */
  UI_HISTORY,              /* audit log of fills (ui_history.c) */
  UI_IDLE,                 /* neutral screen after the idle timeout (vault still unlocked) */
  UI_QR,                   /* QR code of public data (ui_qr.c) */
  UI_GAME,                 /* games (app/games/: stack.c, firewall.c, defrag.c, worm.c, packer.c; INKVAULT_GAMES) */
  UI_PAIRS,                /* paired computers (ui_pairs.c, INKVAULT_SECURE_LINK) */
  UI_PWCHECK,              /* weak and reused passwords (ui_pwcheck.c) */
  UI_UPDATE,               /* firmware update: the vault is locked, the chip restarts into ST's USB bootloader */
  UI_DRIVE,                /* vault files on the USB drive: show / hide after a B4 hold (ui_drive.c, vdrive.h) */
  UI_FOCUS,                /* focus timer: work rounds and breaks with Vix (ui_focus.c) */
  UI_SCREEN_COUNT,
} ui_screen_t;

typedef enum {
  PIN_UNLOCK, PIN_CREATE1, PIN_CREATE2,
  PIN_CHANGE_OLD, PIN_CHANGE1, PIN_CHANGE2,   /* change PIN from the settings */
  PIN_UPDATE,                                 /* settings -> firmware update: the current PIN first */
  PIN_DURESS1, PIN_DURESS2,                   /* settings -> duress PIN, entered twice */
} ui_pin_mode_t;

/* Button positions as quadrant indices (reading order of the 2x2 block). */
#define UI_Q_B1 0   /* upper left  */
#define UI_Q_B4 1   /* upper right */
#define UI_Q_B2 2   /* lower left  */
#define UI_Q_B3 3   /* lower right */
int ui_button_quad(uint8_t button);

/* Change screen; full = show it with a FULL refresh (red accents). */
void ui_go(ui_screen_t s, bool full);
void ui_go_clean(ui_screen_t s);   /* fast B/W ghost cleanup instead of a FULL */
void ui_redraw(void);
ui_screen_t ui_current(void);
ui_screen_t ui_message_next(void);       /* where the message screen goes next */
uint32_t ui_now_unix(bool *valid);   /* RTC, UTC */
bool ui_local_now(rtc_datetime_t *dt);   /* local date and time; false while the clock is not set */
bool ui_local_at(uint32_t later_s, rtc_datetime_t *dt);   /* the same, later_s seconds from now */

/* Vix by the time of day and the season (ui_vix.c, geek theme). */
typedef enum { VIX_NIGHT = 0, VIX_MORNING, VIX_DAY, VIX_EVENING, VIX_TOD_COUNT } vix_tod_t;
typedef enum { VIX_PLAIN = 0, VIX_WINTER, VIX_NEWYEAR, VIX_SEASON_COUNT } vix_season_t;
vix_tod_t ui_vix_tod(void);
vix_season_t ui_vix_season(void);
bool ui_vix_hat(void);                    /* winter and New Year: the hat over the head */
int ui_peek_side(void);                   /* the edge Vix peeks from now: 0 right, 1 left, 2 top, -1 none */
void ui_vix_idle(int x, int y);           /* the 40x32 head at (x, y) with its face, hat and props */
const char *ui_vix_idle_line(void);       /* the line under it on the idle screen */
void ui_vix_lock(int x, int y);           /* the season's prop on the lock screen at (x, y) */
/* Vix's mood, the poke and the status page (ui_vix.c). */
void ui_vix_page_head(int x, int y);      /* the head beside the clock while the computer's page is up */
const char *ui_vix_page_line(void);       /* the poke's word for the line under the page, or NULL */
void ui_vix_tick(uint32_t now);           /* a poke's face goes back after a few seconds */
void ui_vix_scan(void);                   /* the password check's counts for the mood (on the way to the idle screen) */
void ui_vix_unlocked(uint8_t wrong_pins, bool tamper); /* wrong PINs typed before this unlock, a tamper record */
void ui_vix_forget(void);                 /* at a lock: the mood's facts end with the session */
uint8_t ui_host_notice(void);             /* the notice on the idle screen (0 none, 2 fill blocked, 4 expires, 5 backup) */
int ui_host_page_worry(void);             /* 0 fine, 1 a gauge over 75 %, 2 over 90 % or a text saying it failed */
bool ui_pwcheck_counts(uint16_t *bad, uint16_t *old);  /* reused + weak, and old passwords; false while locked */
bool ui_is_geek(void);

/* Device fingerprint (devfp.h, fp_art.h): "fp 7K3Q-9XAB" ("fp ----" if the engines failed), and the
 * block of FP_BLOCK_H rows at y: the mirrored 5x5 picture in a frame, beside it that line and a
 * caption, centred as a whole. */
#define FP_BLOCK_H 34
const char *ui_fp_line(void);
/* Firmware update over USB: lock the vault, show the update screen, then restart into ST's ROM USB
 * bootloader (DFU) once the e-paper holds that screen. Called after the PIN was checked. */
void ui_update_start(void);
void ui_fp_block(int y, const char *caption);

/* Message screen: up to 3 lines, then go to next (after ms, or B4). */
void ui_message(const char *title, const char *l1, const char *l2, const char *l3, ui_screen_t next,
                uint32_t ms);
/* Same with an animated Vix above the text (geek mode; IVG_ASSET_COUNT = none). */
void ui_message_anim(ivg_asset_id_t anim, const char *title, const char *l1, const char *l2,
                     const char *l3, ui_screen_t next, uint32_t ms);
/* A still picture in colour (geek theme) above the lines, shown with a FULL refresh (fox-fire after a backup). */
void ui_message_still(ivg_asset_id_t img, const char *title, const char *l1, const char *l2, const char *l3,
                      ui_screen_t next, uint32_t ms);

/* Settings (ui.c): the live copy; mark after a change, commit applies it
 * and with store = true writes it to the vault state record. */
settings_t *ui_settings(void);
/* The computer's status page (ui_hostpage.c) */
void ui_host_page_render(int y0, int y1);
void ui_host_page_tick(uint32_t now);
void ui_settings_load(void);             /* from the vault (defaults without one) */
void ui_settings_mark(void);
bool ui_settings_commit(bool store);
bool ui_settings_dirty(void);
/* The changes on the settings screen protect less than the stored values (settings_weaker): the
 * kconfirm value for the owner's hold. */
bool ui_settings_weaker(uint32_t *arg);

/* ui_settings.c */
void ui_settings_open(void);
void ui_settings_render(bool full);
void ui_settings_event(const button_evt_t *e);

/* ui_pin.c */
void ui_pin_start(ui_pin_mode_t mode, ui_screen_t after_unlock);
void ui_pin_render(bool full);
void ui_pin_event(const button_evt_t *e);
void ui_pin_debug_grid(char out[17]);
void ui_pin_cancel(void);               /* wipe a half-entered PIN (lock) */

/* ui_vault.c */
void ui_vault_on_unlock(void);       /* start building the entry cache (in slices from ui_vault_tick) */
bool ui_vault_building(void);        /* a list rebuild is running: drawing waits for it */
void ui_vault_on_lock(void);         /* wipe the cache */
void ui_vault_open_totp(void);
void ui_vault_render(ui_screen_t s, bool full);
void ui_vault_event(ui_screen_t s, const button_evt_t *e);
void ui_vault_tick(ui_screen_t s);
void ui_vault_mark_dirty(void);
void ui_vault_open_entry(uint16_t id);   /* FULL refresh */
void ui_vault_open_entry_from(uint16_t id, ui_screen_t back);   /* BACK returns to `back` */
void ui_vault_hide_secrets(void);        /* mask a revealed password */
bool ui_vault_qr(uint16_t id);           /* QR of the entry's http(s) URL; false if it has none */

/* ui_menu.c */
void ui_menu_open(void);
void ui_menu_render(bool full);
void ui_menu_event(const button_evt_t *e);

/* ui_anim.c: one animated sprite per screen (see the file header). */
void ui_anim_sprite(ivg_asset_id_t id, int x, int y, uint8_t loops);   /* from a render function */
void ui_anim_poll(void);
void ui_anim_reset(void);                /* screen change */
bool ui_anim_replay(uint8_t loops);
bool ui_anim_hold(int step);             /* console: freeze on a step (captures) */
void ui_anim_print(void);

/* ui_qr.c: an entry's site URL as a QR code (public data only) */
bool ui_qr_site(const char *url, ui_screen_t back);
void ui_qr_render(bool full);
void ui_qr_event(const button_evt_t *e);
void ui_qr_tick(void);
void ui_qr_wipe(void);

/* ui_link.c (the rest is in ui.h) */
void ui_link_render(bool full);
void ui_link_event(const button_evt_t *e);

/* ui_words.c: word picker for the six backup words (restore). */
void ui_words_reset(void);
void ui_words_take(uint16_t idx[6]);
uint8_t ui_words_done(void);
void ui_words_render(int y, ui_key_t keys[5]);
int ui_words_event(const button_evt_t *e);   /* 0 go on, 1 complete, -1 cancel */

/* ui_backup.c: set up the backup words (menu). */
void ui_backup_open(void);
void ui_backup_render(bool full);
void ui_backup_event(const button_evt_t *e);
void ui_backup_tick(void);
void ui_backup_wipe(void);                  /* lock: forget the words */

/* ui_history.c */
void ui_pairs_open(void);
void ui_pairs_render(bool full);
void ui_pairs_event(const button_evt_t *e);
void ui_pwcheck_open(void);
void ui_pwcheck_render(bool full);
void ui_pwcheck_event(const button_evt_t *e);
const char *ui_pairs_count_str(void);      /* "none" or the number, for the menu */
void ui_history_open(void);
void ui_history_render(bool full);
void ui_history_event(const button_evt_t *e);

/* ui_about.c */
void ui_about_open(ui_screen_t back);
void ui_about_render(bool full);
void ui_about_event(const button_evt_t *e);
void ui_drive_open(ui_screen_t back);
void ui_drive_render(bool full);
void ui_drive_event(const button_evt_t *e);
void ui_drive_tick(void);
void ui_focus_open(ui_screen_t back);
void ui_focus_render(bool full);
void ui_focus_event(const button_evt_t *e);
void ui_focus_tick(void);
bool ui_focus_running(void);                      /* a part runs (or is paused): no sleep */
void ui_focus_short(char *out, unsigned max);     /* "focus 12m" for the idle and lock screens */
void ui_peek_tick(uint32_t now);
void ui_peek_render(void);

/* ui_gen.c */
void ui_gen_open(void);
void ui_gen_wipe(void);
void ui_gen_reload_options(void);        /* after the settings were loaded */
void ui_gen_render(ui_screen_t s, bool full);
void ui_gen_event(ui_screen_t s, const button_evt_t *e);

#endif /* UI_INTERNAL_H */
