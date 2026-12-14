/* Device settings (UI mode, auto-lock, time zone, LEDs, sleep, generator
 * options), packed into one 32-bit word that is stored in the vault state
 * record (vault_save_settings). Not secret; they must be readable while the
 * vault is locked (lock screen clock, mode). Without a vault the defaults
 * apply; a wipe resets them. Hardware-independent: tested on the host. */
#ifndef SETTINGS_H
#define SETTINGS_H

#include <stdbool.h>
#include <stdint.h>

#include "pwgen.h"

#define SETTINGS_TZ_STEP_MIN   15
#define SETTINGS_TZ_MIN       (-12 * 60)
#define SETTINGS_TZ_MAX       (14 * 60)

typedef struct {
  bool geek;             /* UI mode: false = strict */
  bool leds;             /* status LEDs (the red typing warning always blinks) */
  uint8_t autolock;      /* index into settings_autolock_s[] */
  int16_t tz_min;        /* local time = UTC + tz_min (multiple of 15) */
  uint8_t sleep;         /* index into settings_sleep_s[] */
  pwgen_opts_t gen;      /* password generator */
  uint8_t full_refresh;  /* e-paper ghosting cleanup: SETTINGS_FULL_* (second settings byte) */
  uint8_t idle;          /* index into settings_idle_s[] (second settings byte) */
  bool usb_lock;         /* lock when the USB host goes away (second settings byte, bit 5 = off) */
  bool host_info;        /* show host status / notifications on the idle screen (bit 6 = off) */
  bool sort_az;          /* entry list in A-Z title order (bit 7 = on); off = the order the entries were added */
  bool dark;             /* dark theme: white on black (third settings byte, bit 0) */
  bool host_text;        /* computer text: a paired computer's status page with its own words (third byte, bit 1) */
  uint8_t clean;         /* index into settings_clean_min[]: how long SCREEN CLEAN runs (third byte, bits 2-3) */
} settings_t;

/* Full (flashing, ~21 s) refreshes that clean up ghosting: rare is the default
 * (stored 0, so old records get it). Screens that need red still refresh fully. */
#define SETTINGS_FULL_RARE    0u   /* after 200 partial refreshes or 10 min idle */
#define SETTINGS_FULL_NORMAL  1u   /* after 50 partials or 2 min idle */
#define SETTINGS_FULL_OFF     2u   /* never for cleanup */
#define SETTINGS_FULL_COUNT   3u

#define SETTINGS_AUTOLOCK_COUNT 6u
#define SETTINGS_SLEEP_COUNT    5u
#define SETTINGS_IDLE_COUNT     5u
#define SETTINGS_CLEAN_COUNT    4u
/* Screen clean (the flashing panel cleanup): minutes it runs unless a button stops it; [0] = 10 h, the default. */
extern const uint16_t settings_clean_min[SETTINGS_CLEAN_COUNT];
extern const uint16_t settings_autolock_s[SETTINGS_AUTOLOCK_COUNT];   /* 0 = off */
extern const uint16_t settings_sleep_s[SETTINGS_SLEEP_COUNT];         /* 0 = off */
/* Idle screen: after this long without a button (or a new screen) the unlocked device shows a
 * neutral idle screen; separate from the auto-lock. 0 = off. */
extern const uint16_t settings_idle_s[SETTINGS_IDLE_COUNT];

void settings_defaults(settings_t *s);
/* Word with bit 31 set (0 never occurs: 0 = "no settings stored"). */
uint32_t settings_pack(const settings_t *s);
/* Decode; invalid or missing fields fall back to the defaults. Returns
 * false when w holds no settings (all defaults). */
bool settings_unpack(uint32_t w, settings_t *s);
/* The second settings byte (vault state record): bits 0-1 full-refresh mode, bits 2-4 idle screen
 * (0 = the build's default, k = index k - 1; older records hold 0 and get the default), bit 5 USB-loss
 * lock OFF, bit 6 host info OFF (0 = on, so older records get them on), bit 7 entry list A-Z (older records:
 * the order the entries were added). */
uint8_t settings_pack_ext(const settings_t *s);
void settings_unpack_ext(uint8_t b, settings_t *s);
/* The third settings byte: bit 0 dark theme, bit 1 computer text on, bits 2-3 screen-clean time; 0 in older records
 * (light, off, 10 h). */
uint8_t settings_pack_ext2(const settings_t *s);
void settings_unpack_ext2(uint8_t b, settings_t *s);
const char *settings_full_str(uint8_t mode);

/* The protective settings stored in (w, ext): auto-lock seconds (0 = off) and the USB-loss lock. */
void settings_guard(uint32_t w, uint16_t ext, uint16_t *autolock_s, bool *usb_lock);
/* Computer text stored in ext (third byte, bit 1). */
bool settings_host_text(uint16_t ext);
/* The new values protect less: the device locks later or never, the USB-loss lock goes off or computer text
 * goes on. Saving such a change needs the owner's hold seen by the kernel (vault_save_settings2). */
bool settings_weaker(uint32_t old_w, uint16_t old_ext, uint32_t new_w, uint16_t new_ext);
/* The value the owner's hold binds to (kconfirm.h KC_OP_SETTINGS): auto-lock seconds, usb lock, computer text. */
uint32_t settings_guard_arg(uint32_t w, uint16_t ext);

/* "2 min", "off", "+01:00" ... */
void settings_seconds_str(uint16_t s, char *out, unsigned max);
void settings_tz_str(int16_t tz_min, char *out, unsigned max);

#endif /* SETTINGS_H */
