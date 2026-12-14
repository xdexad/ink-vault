/* Settings word layout (settings.h):
 *   bit 0      geek
 *   bit 1      LEDs off
 *   bits 2-4   auto-lock index
 *   bits 5-11  time zone, signed, in 15-minute steps (-48..+56)
 *   bits 12-14 sleep index
 *   bit 15     generator mode (1 = words)
 *   bits 16-22 generator length (8..64)
 *   bits 23-26 generator classes
 *   bit 27     generator: no ambiguous characters
 *   bits 28-30 generator words - 4 (0..6)
 *   bit 31     1 = settings present
 */
#include "settings.h"

#include <stdio.h>
#include <string.h>

const uint16_t settings_autolock_s[SETTINGS_AUTOLOCK_COUNT] = { 0, 30, 60, 120, 300, 600 };
const uint16_t settings_sleep_s[SETTINGS_SLEEP_COUNT] = { 0, 60, 120, 300, 600 };
const uint16_t settings_idle_s[SETTINGS_IDLE_COUNT] = { 0, 60, 120, 300, 600 };
const uint16_t settings_clean_min[SETTINGS_CLEAN_COUNT] = { 600, 30, 60, 180 };

#define DEFAULT_AUTOLOCK 3u     /* 2 min */
#define DEFAULT_SLEEP    3u     /* 5 min */
#if defined(INKVAULT_DEMO_BUILD) && INKVAULT_DEMO_BUILD
#define DEFAULT_IDLE     2u     /* 2 min in the demo build */
#else
#define DEFAULT_IDLE     3u     /* 5 min while developing */
#endif

void settings_defaults(settings_t *s)
{
  memset(s, 0, sizeof(*s));
  s->geek = false;
  s->leds = true;
  s->autolock = DEFAULT_AUTOLOCK;
  s->tz_min = 0;
  s->sleep = DEFAULT_SLEEP;
  s->idle = DEFAULT_IDLE;
  s->usb_lock = true;
  s->host_info = true;
  s->sort_az = false;
  s->dark = false;
  s->host_text = false;
  s->clean = 0;
  pwgen_defaults(&s->gen);
}

uint32_t settings_pack(const settings_t *s)
{
  uint32_t w = 1u << 31;
  int32_t tz = s->tz_min / SETTINGS_TZ_STEP_MIN;
  w |= s->geek ? 1u : 0u;
  w |= s->leds ? 0u : 2u;
  w |= (uint32_t)(s->autolock & 7u) << 2;
  w |= ((uint32_t)tz & 0x7Fu) << 5;
  w |= (uint32_t)(s->sleep & 7u) << 12;
  w |= (s->gen.mode == PWGEN_WORDS ? 1u : 0u) << 15;
  w |= (uint32_t)(s->gen.length & 0x7Fu) << 16;
  w |= (uint32_t)(s->gen.classes & 0x0Fu) << 23;
  w |= (s->gen.no_ambiguous ? 1u : 0u) << 27;
  w |= (uint32_t)((s->gen.words - PWGEN_WORDS_MIN) & 7u) << 28;
  return w;
}

bool settings_unpack(uint32_t w, settings_t *s)
{
  settings_defaults(s);
  if ((w & (1u << 31)) == 0u) return false;
  s->geek = (w & 1u) != 0u;
  s->leds = (w & 2u) == 0u;
  uint8_t al = (uint8_t)((w >> 2) & 7u);
  if (al < SETTINGS_AUTOLOCK_COUNT) s->autolock = al;
  int32_t tz = (int32_t)((w >> 5) & 0x7Fu);
  if (tz & 0x40) tz -= 0x80;                              /* sign-extend 7 bits */
  tz *= SETTINGS_TZ_STEP_MIN;
  if (tz >= SETTINGS_TZ_MIN && tz <= SETTINGS_TZ_MAX) s->tz_min = (int16_t)tz;
  uint8_t sl = (uint8_t)((w >> 12) & 7u);
  if (sl < SETTINGS_SLEEP_COUNT) s->sleep = sl;
  pwgen_opts_t g = s->gen;
  g.mode = ((w >> 15) & 1u) ? PWGEN_WORDS : PWGEN_CHARS;
  g.length = (uint8_t)((w >> 16) & 0x7Fu);
  g.classes = (uint8_t)((w >> 23) & 0x0Fu);
  g.no_ambiguous = ((w >> 27) & 1u) != 0u;
  g.words = (uint8_t)(((w >> 28) & 7u) + PWGEN_WORDS_MIN);
  pwgen_opts_t chk = g;
  chk.mode = PWGEN_CHARS;                                 /* both halves must be valid */
  pwgen_opts_t chk2 = g;
  chk2.mode = PWGEN_WORDS;
  if (pwgen_valid(&chk) && pwgen_valid(&chk2)) s->gen = g;
  return true;
}

void settings_seconds_str(uint16_t s, char *out, unsigned max)
{
  if (s == 0u) snprintf(out, max, "off");
  else if (s < 60u) snprintf(out, max, "%u s", s);
  else snprintf(out, max, "%u min", s / 60u);
}

void settings_tz_str(int16_t tz_min, char *out, unsigned max)
{
  int m = tz_min < 0 ? -tz_min : tz_min;
  snprintf(out, max, "%c%02d:%02d", tz_min < 0 ? '-' : '+', m / 60, m % 60);
}

uint8_t settings_pack_ext(const settings_t *s)
{
  uint8_t idle = (s->idle == DEFAULT_IDLE || s->idle >= SETTINGS_IDLE_COUNT) ? 0u : (uint8_t)(s->idle + 1u);
  return (uint8_t)((s->full_refresh & 3u) | (idle << 2) | (s->usb_lock ? 0u : 0x20u) | (s->host_info ? 0u : 0x40u) |
                   (s->sort_az ? 0x80u : 0u));
}

void settings_unpack_ext(uint8_t b, settings_t *s)
{
  uint8_t m = (uint8_t)(b & 3u);
  s->full_refresh = (m < SETTINGS_FULL_COUNT) ? m : SETTINGS_FULL_RARE;
  uint8_t i = (uint8_t)((b >> 2) & 7u);
  s->idle = (i == 0u || i > SETTINGS_IDLE_COUNT) ? DEFAULT_IDLE : (uint8_t)(i - 1u);
  s->usb_lock = (b & 0x20u) == 0u;
  s->host_info = (b & 0x40u) == 0u;
  s->sort_az = (b & 0x80u) != 0u;
}

uint8_t settings_pack_ext2(const settings_t *s)
{
  return (uint8_t)((s->dark ? 1u : 0u) | (s->host_text ? 2u : 0u) | (uint8_t)((s->clean & 3u) << 2));
}

void settings_unpack_ext2(uint8_t b, settings_t *s)
{
  s->dark = (b & 1u) != 0u;
  s->host_text = (b & 2u) != 0u;
  s->clean = (uint8_t)((b >> 2) & 3u);
}

const char *settings_full_str(uint8_t mode)
{
  static const char *const n[SETTINGS_FULL_COUNT] = { "rare", "normal", "off" };
  return mode < SETTINGS_FULL_COUNT ? n[mode] : "?";
}

void settings_guard(uint32_t w, uint16_t ext, uint16_t *autolock_s, bool *usb_lock)
{
  settings_t s;
  (void)settings_unpack(w, &s);
  settings_unpack_ext((uint8_t)ext, &s);
  *autolock_s = settings_autolock_s[s.autolock < SETTINGS_AUTOLOCK_COUNT ? s.autolock : 0u];
  *usb_lock = s.usb_lock;
}

bool settings_weaker(uint32_t old_w, uint16_t old_ext, uint32_t new_w, uint16_t new_ext)
{
  uint16_t a0, a1;
  bool u0, u1;
  settings_guard(old_w, old_ext, &a0, &u0);
  settings_guard(new_w, new_ext, &a1, &u1);
  bool later = a0 != 0u && (a1 == 0u || a1 > a0);
  return later || (u0 && !u1) || (!settings_host_text(old_ext) && settings_host_text(new_ext));
}

bool settings_host_text(uint16_t ext)
{
  return (ext & 0x200u) != 0u;
}

uint32_t settings_guard_arg(uint32_t w, uint16_t ext)
{
  uint16_t al = 0;
  bool usb = false;
  settings_guard(w, ext, &al, &usb);
  /* the layout of kconfirm_settings_arg() (kconfirm.h) plus bit 17 computer text */
  return (uint32_t)al | (usb ? 1u << 16 : 0u) | (settings_host_text(ext) ? 1u << 17 : 0u);
}
