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
} settings_t;

#define SETTINGS_AUTOLOCK_COUNT 6u
#define SETTINGS_SLEEP_COUNT    5u
extern const uint16_t settings_autolock_s[SETTINGS_AUTOLOCK_COUNT];   /* 0 = off */
extern const uint16_t settings_sleep_s[SETTINGS_SLEEP_COUNT];         /* 0 = off */

void settings_defaults(settings_t *s);
/* Word with bit 31 set (0 never occurs: 0 = "no settings stored"). */
uint32_t settings_pack(const settings_t *s);
/* Decode; invalid or missing fields fall back to the defaults. Returns
 * false when w holds no settings (all defaults). */
bool settings_unpack(uint32_t w, settings_t *s);

/* "2 min", "off", "+01:00" ... */
void settings_seconds_str(uint16_t s, char *out, unsigned max);
void settings_tz_str(int16_t tz_min, char *out, unsigned max);

#endif /* SETTINGS_H */
