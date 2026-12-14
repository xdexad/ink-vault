/* Host tests for the settings word (app/settings.c). */
#include <stdio.h>
#include <string.h>

#include "settings.h"

static int failures;
#define CHECK(c)                                                         \
  do {                                                                   \
    if (!(c)) {                                                          \
      printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c);                \
      failures++;                                                        \
    }                                                                    \
  } while (0)

static bool same(const settings_t *a, const settings_t *b)
{
  return a->geek == b->geek && a->leds == b->leds && a->autolock == b->autolock && a->tz_min == b->tz_min &&
         a->sleep == b->sleep && a->gen.mode == b->gen.mode && a->gen.length == b->gen.length &&
         a->gen.classes == b->gen.classes && a->gen.no_ambiguous == b->gen.no_ambiguous &&
         a->gen.words == b->gen.words;
}

int main(void)
{
  settings_t d, s, r;
  settings_defaults(&d);

  /* nothing stored (old records: reserved word 0) -> defaults */
  CHECK(!settings_unpack(0, &r) && same(&r, &d));
  CHECK(settings_pack(&d) != 0u);
  CHECK(settings_unpack(settings_pack(&d), &r) && same(&r, &d));

  /* round trip over all fields and edge values */
  for (int tz = SETTINGS_TZ_MIN; tz <= SETTINGS_TZ_MAX; tz += SETTINGS_TZ_STEP_MIN) {
    for (unsigned al = 0; al < SETTINGS_AUTOLOCK_COUNT; al++) {
      s = d;
      s.tz_min = (int16_t)tz;
      s.autolock = (uint8_t)al;
      s.geek = (tz & 16) != 0;
      s.leds = (al & 1) != 0;
      s.sleep = (uint8_t)(al % SETTINGS_SLEEP_COUNT);
      s.gen.mode = (al & 1) ? PWGEN_WORDS : PWGEN_CHARS;
      s.gen.length = (uint8_t)(PWGEN_LEN_MIN + (unsigned)(tz - SETTINGS_TZ_MIN) % (PWGEN_LEN_MAX - PWGEN_LEN_MIN + 1));
      s.gen.classes = (uint8_t)(1u + al % 15u);
      s.gen.no_ambiguous = (al & 2) != 0;
      s.gen.words = (uint8_t)(PWGEN_WORDS_MIN + al % (PWGEN_WORDS_MAX - PWGEN_WORDS_MIN + 1));
      uint32_t w = settings_pack(&s);
      CHECK(settings_unpack(w, &r));
      if (!same(&r, &s)) {
        printf("round trip failed tz %d al %u: %08x\n", tz, al, w);
        failures++;
      }
    }
  }

  /* invalid fields fall back to defaults, the rest is kept */
  s = d;
  s.geek = true;
  uint32_t w = settings_pack(&s);
  w |= 7u << 2;                         /* auto-lock index 7: invalid */
  w &= ~(0x0Fu << 23);                  /* no generator classes: invalid */
  CHECK(settings_unpack(w, &r));
  CHECK(r.geek && r.autolock == d.autolock && r.gen.classes == d.gen.classes);

  char str[16];
  settings_tz_str(60, str, sizeof(str));
  CHECK(strcmp(str, "+01:00") == 0);
  settings_tz_str(-210, str, sizeof(str));
  CHECK(strcmp(str, "-03:30") == 0);
  settings_seconds_str(0, str, sizeof(str));
  CHECK(strcmp(str, "off") == 0);
  settings_seconds_str(30, str, sizeof(str));
  CHECK(strcmp(str, "30 s") == 0);
  settings_seconds_str(120, str, sizeof(str));
  CHECK(strcmp(str, "2 min") == 0);

  {
    settings_t a, b;
    settings_defaults(&a);
    CHECK(a.full_refresh == SETTINGS_FULL_RARE && settings_pack_ext(&a) == 0u);
    for (uint8_t m = 0; m < SETTINGS_FULL_COUNT; m++) {
      a.full_refresh = m;
      settings_defaults(&b);
      settings_unpack_ext(settings_pack_ext(&a), &b);
      CHECK(b.full_refresh == m);
    }
    settings_unpack_ext(3u, &b);
    CHECK(b.full_refresh == SETTINGS_FULL_RARE);
  }
  {                                             /* idle screen in bits 2-4 of the ext byte */
    settings_t a, b;
    settings_defaults(&a);
    uint8_t def = a.idle;
    CHECK(def < SETTINGS_IDLE_COUNT && settings_idle_s[def] != 0u);   /* on by default */
    settings_unpack_ext(0u, &b);                /* old records: default */
    CHECK(b.idle == def);
    for (uint8_t i = 0; i < SETTINGS_IDLE_COUNT; i++) {
      a.idle = i;
      a.full_refresh = SETTINGS_FULL_OFF;
      settings_defaults(&b);
      settings_unpack_ext(settings_pack_ext(&a), &b);
      CHECK(b.idle == i && b.full_refresh == SETTINGS_FULL_OFF);
    }
    settings_unpack_ext((uint8_t)(7u << 2), &b);  /* out of range: default */
    CHECK(b.idle == def);
  }
  {                                             /* usb lock (bit 5) / host info (bit 6): on by default */
    settings_t a, b;
    settings_defaults(&a);
    CHECK(a.usb_lock && a.host_info && settings_pack_ext(&a) == 0u);
    a.usb_lock = false;
    settings_unpack_ext(settings_pack_ext(&a), &b);
    CHECK(!b.usb_lock && b.host_info);
    a.usb_lock = true;
    a.host_info = false;
    settings_unpack_ext(settings_pack_ext(&a), &b);
    CHECK(b.usb_lock && !b.host_info);
  }
  {                                             /* list order (bit 7): added order by default */
    settings_t a, b;
    settings_defaults(&a);
    CHECK(!a.sort_az && settings_pack_ext(&a) == 0u);
    a.sort_az = true;
    CHECK(settings_pack_ext(&a) == 0x80u);
    settings_unpack_ext(settings_pack_ext(&a), &b);
    CHECK(b.sort_az && b.usb_lock && b.host_info && b.full_refresh == a.full_refresh && b.idle == a.idle);
    settings_unpack_ext(0x7Fu, &b);             /* every other field set: order stays off */
    CHECK(!b.sort_az);
  }
  {                                             /* theme (third byte, bit 0): light by default */
    settings_t a, b;
    settings_defaults(&a);
    CHECK(!a.dark && settings_pack_ext2(&a) == 0u);
    a.dark = true;
    CHECK(settings_pack_ext2(&a) == 1u);
    settings_unpack_ext2(settings_pack_ext2(&a), &b);
    CHECK(b.dark);
    settings_unpack_ext2(0u, &b);               /* older records: light */
    CHECK(!b.dark);
  }
  {                                             /* weaker = locks later or never, or the usb lock goes off */
    settings_t a, b;
    settings_defaults(&a);
    a.autolock = 2u;                            /* 60 s */
    a.usb_lock = true;
    b = a;
    uint32_t wa = settings_pack(&a);
    uint16_t ea = settings_pack_ext(&a);
    uint16_t al = 0;
    bool usb = false;
    settings_guard(wa, ea, &al, &usb);
    CHECK(al == 60u && usb);
    b.autolock = 1u;
    CHECK(!settings_weaker(wa, ea, settings_pack(&b), settings_pack_ext(&b)));     /* 30 s: stricter */
    b.autolock = 3u;
    CHECK(settings_weaker(wa, ea, settings_pack(&b), settings_pack_ext(&b)));      /* 120 s */
    b.autolock = 0u;
    CHECK(settings_weaker(wa, ea, settings_pack(&b), settings_pack_ext(&b)));      /* off */
    CHECK(!settings_weaker(settings_pack(&b), ea, wa, ea));                        /* off -> 60 s */
    b = a;
    b.usb_lock = false;
    CHECK(settings_weaker(wa, ea, settings_pack(&b), settings_pack_ext(&b)));
    CHECK(!settings_weaker(settings_pack(&b), settings_pack_ext(&b), wa, ea));     /* usb lock on again */
    b = a;
    b.geek = !a.geek;
    b.dark = true;
    b.tz_min = 60;
    CHECK(!settings_weaker(wa, ea, settings_pack(&b), settings_pack_ext(&b)));     /* other fields: free */
    /* computer text (third byte, bit 1): on is weaker, off is free; the hold's value carries it in bit 17 */
    b = a;
    b.host_text = true;
    uint16_t eb = (uint16_t)(settings_pack_ext(&b) | (uint16_t)settings_pack_ext2(&b) << 8);
    CHECK(settings_pack_ext2(&b) == 2u && settings_host_text(eb) && !settings_host_text(ea));
    CHECK(settings_weaker(wa, ea, settings_pack(&b), eb));
    CHECK(!settings_weaker(settings_pack(&b), eb, wa, ea));
    CHECK(!settings_weaker(settings_pack(&b), eb, settings_pack(&b), eb));
    CHECK((settings_guard_arg(settings_pack(&b), eb) >> 17) == 1u);
    CHECK((settings_guard_arg(wa, ea) >> 17) == 0u);
    settings_t c;
    settings_defaults(&c);
    CHECK(!c.host_text);
    settings_unpack_ext2(2u, &c);
    CHECK(c.host_text && !c.dark && c.clean == 0u);
    CHECK(settings_clean_min[0] == 600u);                          /* older records: 10 h as before */
    for (uint8_t k = 0; k < SETTINGS_CLEAN_COUNT; k++) {
      settings_t e = a, f;
      e.clean = k;
      settings_defaults(&f);
      settings_unpack_ext2(settings_pack_ext2(&e), &f);
      CHECK(f.clean == k && f.dark == e.dark && f.host_text == e.host_text);
      CHECK(!settings_weaker(wa, ea, settings_pack(&e),
                             (uint16_t)(settings_pack_ext(&e) | (uint16_t)settings_pack_ext2(&e) << 8)));
    }
  }
  printf(failures ? "FAILED (%d failures)\n" : "OK (%d failures)\n", failures);
  return failures ? 1 : 0;
}
