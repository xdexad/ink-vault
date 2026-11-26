/* UI core: screen switching, refresh requests, timers, auto-lock and the
 * system screens (boot, lock, setup, wrong PIN, wiped, message).
 * Layouts follow the e-paper design mockups (strict and geek sheets). */
#include "ui.h"

#include <stdio.h>
#include <string.h>

#include "console.h"
#include "crypto.h"
#include "display.h"
#include "epd_ssd1680.h"
#include "leds.h"
#include "main.h"
#include "power.h"
#include "rtc_clock.h"
#include "settings.h"
#include "ui_internal.h"
#include "usb.h"
#include "vault.h"
#include "version.h"
#include "vlog.h"

#define BOOT_SHOW_MS       3000u

static const char *const screen_names[UI_SCREEN_COUNT] = {
  "boot", "lock", "setup", "pin", "denied", "wiped", "list", "entry", "totp", "confirm", "message",
  "menu", "gen", "genopt", "settings", "sleep", "about", "link", "backup",
};

static struct {
  ui_screen_t screen;
  bool full_pending;
  bool crypto_ok;
  settings_t set;            /* persistent settings (vault state record) */
  bool set_dirty;            /* changed, not stored yet */
  bool sleep_now;            /* console: sleep without waiting for the timeout */
  bool drawn_usb;            /* USB state shown on the lock screen */
  uint32_t entered_ms;
  uint32_t last_input_ms;
  uint32_t drawn_minute;
  char fingerprint[10];
  /* message screen */
  char msg_title[22];
  char msg[3][22];
  ui_screen_t msg_next;
  uint32_t msg_ms;
  ivg_asset_id_t msg_anim;   /* IVG_ASSET_COUNT = none */
} u;

/* ------------------------------------------------------------------ */
/* Helpers                                                             */

int ui_button_quad(uint8_t button)
{
  switch (button) {
    case 1: return UI_Q_B1;
    case 4: return UI_Q_B4;
    case 2: return UI_Q_B2;
    default: return UI_Q_B3;
  }
}

uint32_t ui_now_unix(bool *valid)
{
  uint32_t t = 0;
  uint16_t ms;
  bool ok = rtc_clock_get_unix(&t, &ms);
  if (valid) *valid = ok;
  return t;
}

bool ui_is_geek(void) { return u.set.geek; }
ui_screen_t ui_current(void) { return u.screen; }

static void update_leds(void)
{
  bool unlocked = (vault_state() == VAULT_UNLOCKED);
  leds_set(LED_BLUE, !u.set.leds ? LED_OFF : unlocked ? LED_ON : LED_HEARTBEAT);
  /* the red typing warning blinks even with the LEDs switched off */
  leds_set(LED_RED, u.screen == UI_CONFIRM ? LED_BLINK_SLOW : LED_OFF);
}

void ui_go(ui_screen_t s, bool full)
{
  u.screen = s;
  u.entered_ms = HAL_GetTick();
  if (full) u.full_pending = true;
  ui_anim_reset();
  update_leds();
  display_request(false);
}

void ui_redraw(void)
{
  display_request(false);
}

void ui_message(const char *title, const char *l1, const char *l2, const char *l3, ui_screen_t next,
                uint32_t ms)
{
  ui_message_anim(IVG_ASSET_COUNT, title, l1, l2, l3, next, ms);
}

void ui_message_anim(ivg_asset_id_t anim, const char *title, const char *l1, const char *l2,
                     const char *l3, ui_screen_t next, uint32_t ms)
{
  u.msg_anim = anim;
  snprintf(u.msg_title, sizeof(u.msg_title), "%s", title ? title : "");
  snprintf(u.msg[0], sizeof(u.msg[0]), "%s", l1 ? l1 : "");
  snprintf(u.msg[1], sizeof(u.msg[1]), "%s", l2 ? l2 : "");
  snprintf(u.msg[2], sizeof(u.msg[2]), "%s", l3 ? l3 : "");
  u.msg_next = next;
  u.msg_ms = ms;
  ui_go(UI_MESSAGE, false);
}

static void local_time(uint32_t unix_s, rtc_datetime_t *dt)
{
  rtc_unix_to_datetime((uint32_t)((int32_t)unix_s + (int32_t)u.set.tz_min * 60), dt);
}

static void make_fingerprint(void)
{
  uint8_t h[32];
  (void)crypto_sha256((const void *)UID_BASE, 12, h);
  snprintf(u.fingerprint, sizeof(u.fingerprint), "%02X%02X-%02X%02X", h[0], h[1], h[2], h[3]);
}

static const ui_key_t K_NONE = { NULL, UK_NORMAL, -1 };

/* ------------------------------------------------------------------ */
/* System screens                                                      */

static void render_boot(bool full)
{
  const uint32_t *uid = (const uint32_t *)UID_BASE;
  char line[24];
  vlog_stats_t vs;
  bool tvalid;
  uint32_t t = ui_now_unix(&tvalid);

  ui_status_bar("inkvault boot", "v" FW_VERSION_SHORT, false);
  int y = UI_TOP + 2;
  ui_text(UI_MARGIN, y, "STM32C5A3", UF_12, GFX_BLACK);
  ui_text(UI_MARGIN, y + 12, "M33 @144MHz", UF_12, GFX_BLACK);
  snprintf(line, sizeof(line), "uid %08lX..", (unsigned long)uid[2]);
  ui_text(UI_MARGIN, y + 24, line, UF_12, GFX_BLACK);
  ui_asset(u.set.geek ? IVG_VIX_HEAD : IVG_LOGO_DROP_SMALL, IVG_VIX_HEAD_HAPPY, u.set.geek ? 84 : 98, y, full, false);

  y += 44;
  const char *ok = "[ ok ]", *bad = "[FAIL]", *na = "[ -- ]";
  snprintf(line, sizeof(line), "%s crypto kat", u.crypto_ok ? ok : bad);
  ui_text(UI_MARGIN, y, line, UF_12, GFX_BLACK);
  snprintf(line, sizeof(line), "%s totp rfc", u.crypto_ok ? ok : bad);
  ui_text(UI_MARGIN, y += 13, line, UF_12, GFX_BLACK);
  snprintf(line, sizeof(line), "%s saes dhuk", u.crypto_ok ? ok : bad);
  ui_text(UI_MARGIN, y += 13, line, UF_12, GFX_BLACK);
  if (tvalid) {
    rtc_datetime_t dt;
    local_time(t, &dt);
    snprintf(line, sizeof(line), "%s rtc %02u:%02u:%02u", ok, dt.hour, dt.min, dt.sec);
  } else {
    snprintf(line, sizeof(line), "%s rtc not set", na);
  }
  ui_text(UI_MARGIN, y += 13, line, UF_12, GFX_BLACK);
  snprintf(line, sizeof(line), "%s usb %s", usb_is_configured() ? ok : na, usb_is_configured() ? "host" : "no host");
  ui_text(UI_MARGIN, y += 13, line, UF_12, GFX_BLACK);
  vlog_get_stats(&vs);
  if (vault_state() == VAULT_NONE) {
    snprintf(line, sizeof(line), "%s no vault", na);
  } else {
    snprintf(line, sizeof(line), "%s vault %lu rec", ok, (unsigned long)vs.records);
  }
  ui_text(UI_MARGIN, y += 13, line, UF_12, GFX_BLACK);
  y += 22;
  ui_text(UI_MARGIN, y, u.crypto_ok ? "> self-test passed" : "> SELF-TEST FAILED", UF_12,
          (u.crypto_ok || !full) ? GFX_BLACK : GFX_RED);
  if (u.set.geek) ui_text(UI_MARGIN, y += 13, "> fox awake", UF_12, GFX_BLACK);
  ui_text(UI_MARGIN, y + 13, ">", UF_12, GFX_BLACK);
  gfx_fill_rect(UI_MARGIN + 12, y + 14, 6, 11, GFX_BLACK);

  ui_key_t k[5] = { K_NONE, K_NONE, K_NONE, K_NONE, { "UNLOCK", UK_NORMAL, -1 } };
  if (vault_state() == VAULT_NONE) k[4].label = "SETUP";
  ui_softkeys(k);
}

static void render_lock(bool full)
{
  bool valid;
  uint32_t t = ui_now_unix(&valid);
  rtc_datetime_t dt;
  char s[24];
  static const char *const wd[7] = { "mon", "tue", "wed", "thu", "fri", "sat", "sun" };
  static const char *const mo[12] = { "jan", "feb", "mar", "apr", "may", "jun",
                                      "jul", "aug", "sep", "oct", "nov", "dec" };

  u.drawn_usb = usb_is_configured();
  ui_status_bar("locked", u.drawn_usb ? "USB +" : "USB -", false);
  if (valid) {
    local_time(t, &dt);
    uint32_t days = (uint32_t)(((int32_t)t + (int32_t)u.set.tz_min * 60) / 86400);
    snprintf(s, sizeof(s), "%02u:%02u", dt.hour, dt.min);
    ui_text_center(26, s, UF_32B, GFX_BLACK);
    snprintf(s, sizeof(s), "%s %u %s %u", wd[(days + 3u) % 7u], dt.day, mo[(dt.month - 1u) % 12u], dt.year);
    ui_text_center(62, s, UF_12, GFX_BLACK);
    u.drawn_minute = (uint32_t)((int32_t)t + (int32_t)u.set.tz_min * 60) / 60u;
  } else {
    ui_text_center(30, "--:--", UF_32B, GFX_BLACK);
    ui_text_center(62, "clock not set", UF_12, GFX_BLACK);
  }

  int y = 88;
  if (u.set.geek) {
    ui_anim_sprite(IVG_ANIM_DOZE, 14, 76, 3);     /* Vix dozes: a few breaths, then rests */
    ui_text(98, 92, "z", UF_12, GFX_BLACK);
    ui_text(104, 84, "Z", UF_14B, GFX_BLACK);
    snprintf(s, sizeof(s), "device %s", u.fingerprint);
    ui_text_center(180, s, UF_12, GFX_BLACK);
    ui_text_center(193, "is it yours?", UF_12, GFX_BLACK);
    y = 212;
  } else {
    ui_asset(IVG_FOX_MINI, 0, 14, y + 8, full, false);
    ui_text(46, y, "device", UF_12, GFX_BLACK);
    ui_text(46, y + 12, u.fingerprint, UF_12, GFX_BLACK);
    ui_text(46, y + 24, "is it yours?", UF_12, GFX_BLACK);
    y += 44;
  }
  ui_hline_dotted(UI_MARGIN, y, UI_W - 2 * UI_MARGIN);
  ui_text_center(y + 8, "offline " UI_SYM_MIDDOT " sealed", UF_12, GFX_BLACK);

  ui_key_t k[5] = { K_NONE, K_NONE, K_NONE, { "TOTP", UK_NORMAL, -1 }, { "UNLOCK", UK_NORMAL, -1 } };
  ui_softkeys(k);
}

static void render_setup(void)
{
  ui_status_bar("inkvault", "setup", false);
  ui_text_center(30, "no vault yet", UF_16B, GFX_BLACK);
  ui_text(UI_MARGIN, 62, "create one with a", UF_12, GFX_BLACK);
  ui_text(UI_MARGIN, 75, "6-symbol PIN", UF_12, GFX_BLACK);
  ui_text(UI_MARGIN, 88, "(hex 0-9 A-F).", UF_12, GFX_BLACK);
  ui_text(UI_MARGIN, 108, "you enter it twice;", UF_12, GFX_BLACK);
  ui_text(UI_MARGIN, 121, "3 wrong PINs later", UF_12, GFX_BLACK);
  ui_text(UI_MARGIN, 134, "wipe the vault.", UF_12, GFX_BLACK);
  ui_hline_dotted(UI_MARGIN, 156, UI_W - 2 * UI_MARGIN);
  ui_text(UI_MARGIN, 164, "keep a backup!", UF_12, GFX_BLACK);
  ui_key_t k[5] = { K_NONE, K_NONE, K_NONE, K_NONE, { "CREATE", UK_PRIMARY, -1 } };
  ui_softkeys(k);
}

static void render_denied(bool full)
{
  char s[24];
  uint8_t left = vault_attempts_left();
  gfx_color_t red = full ? GFX_RED : GFX_BLACK;

  snprintf(s, sizeof(s), "tries %u", left);
  ui_status_bar("unlock", s, false);
  int y = 92;
  if (u.set.geek && left == 1u) {
    ui_anim_sprite(IVG_ANIM_ANGRY, 14, 16, 3);   /* last try: Vix is not amused */
    y = 118;
  } else if (u.set.geek) {
    ui_asset(IVG_VIX_HEAD_HD, IVG_VIX_HEAD_HD_DIZZY, 24, 22, full, false);
  } else {
    for (int row = 0; row < 46; row++) {          /* warning triangle */
      int half = row * 34 / 46;
      gfx_hline(64 - half, 28 + row, 2 * half + 1, red);
    }
    gfx_fill_rect(61, 44, 6, 16, GFX_WHITE);
    gfx_fill_rect(61, 64, 6, 6, GFX_WHITE);
  }
  ui_text_center(y, "WRONG PIN", UF_20B, red);
  snprintf(s, sizeof(s), left == 1u ? "%u try left" : "%u tries left", left);
  ui_text_center(y + 26, s, UF_16B, GFX_BLACK);
  if (left == 1u) {
    y += 50;
    gfx_rect(8, y, UI_W - 16, 46, GFX_BLACK);
    ui_text_center(y + 5, "next failure", UF_12, GFX_BLACK);
    ui_text_center(y + 18, "WIPES the vault", UF_12, red);
    ui_text_center(y + 31, "backup ready?", UF_12, GFX_BLACK);
  }
  ui_key_t k[5] = { K_NONE, K_NONE, K_NONE, { "LOCK", UK_NORMAL, -1 }, { "RETRY", UK_NORMAL, -1 } };
  ui_softkeys(k);
}

static void render_wiped(bool full)
{
  gfx_color_t red = full ? GFX_RED : GFX_BLACK;
  ui_status_bar("vault", "erased", false);
  int y = 26;
  if (u.set.geek) {
    ui_anim_sprite(IVG_ANIM_GHOST, 14, 22, 4);
    y = 126;
  } else {
    ui_text_center(y + 10, "VAULT", UF_20B, red);
    ui_text_center(y + 34, "ERASED", UF_20B, red);
    y += 70;
  }
  ui_text_center(y, "3 wrong PINs:", UF_12, GFX_BLACK);
  ui_text_center(y + 13, "all secrets are gone", UF_12, GFX_BLACK);
  ui_text_center(y + 34, "restore a backup", UF_12, GFX_BLACK);
  ui_text_center(y + 47, "or start a new vault", UF_12, GFX_BLACK);
  ui_key_t k[5] = { K_NONE, K_NONE, K_NONE, K_NONE, { "SETUP", UK_NORMAL, -1 } };
  ui_softkeys(k);
}

/* Sleep screen (mockup sleep): generic, no secrets, no usage hints. Drawn
 * without red (dithered) even on its FULL refresh, so the same picture can
 * be rendered again after the wake-up as the "old" image of a PARTIAL. */
static void render_sleep(void)
{
  int y = 72;
  if (u.set.geek) {
    ui_asset(IVG_VIX_HEAD, IVG_VIX_HEAD_SLEEP, 44, y, false, false);
    y += 44;
  } else {
    ui_asset(IVG_LOGO_DROP, 0, 49, y, false, false);
    y += 52;
  }
  ui_text_center(y, "InkVault", UF_20B, GFX_BLACK);
  ui_text_center(y + 28, "asleep. screen", UF_12, GFX_BLACK);
  ui_text_center(y + 41, "holds no secrets", UF_12, GFX_BLACK);
  ui_text_center(y + 76, "press B4 to wake", UF_12, GFX_BLACK);
}

static void render_message(void)
{
  int y = 100;
  ui_status_bar(u.msg_title, NULL, u.set.geek);
  if (u.set.geek && u.msg_anim < IVG_ASSET_COUNT) {
    ui_anim_sprite(u.msg_anim, 14, 20, 4);
    y = 128;
  }
  for (int i = 0; i < 3; i++) {
    ui_text_center(y + 16 * i, u.msg[i], i == 0 ? UF_14B : UF_12, GFX_BLACK);
  }
  ui_key_t k[5] = { K_NONE, K_NONE, K_NONE, K_NONE, { "OK", UK_NORMAL, -1 } };
  ui_softkeys(k);
}

/* ------------------------------------------------------------------ */
/* Renderer callbacks for the display service                          */

static void ui_render(bool full)
{
  gfx_clear(GFX_WHITE);
  switch (u.screen) {
    case UI_BOOT:    render_boot(full);   break;
    case UI_LOCK:    render_lock(full);   break;
    case UI_NOVAULT: render_setup();      break;
    case UI_PIN:     ui_pin_render(full); break;
    case UI_DENIED:  render_denied(full); break;
    case UI_WIPED:   render_wiped(full);  break;
    case UI_MESSAGE: render_message();    break;
    case UI_SLEEP:   render_sleep();      break;
    case UI_MENU:    ui_menu_render(full); break;
    case UI_SETTINGS: ui_settings_render(full); break;
    case UI_ABOUT:   ui_about_render(full); break;
    case UI_LINK:    ui_link_render(full); break;
    case UI_BACKUP:  ui_backup_render(full); break;
    case UI_GEN:
    case UI_GENOPT:  ui_gen_render(u.screen, full); break;
    default:         ui_vault_render(u.screen, full); break;
  }
}

static bool ui_wants_full(void)
{
  bool f = u.full_pending;
  u.full_pending = false;
  return f;
}

/* ------------------------------------------------------------------ */
/* Events                                                              */

static ui_screen_t home(void)
{
  return vault_state() == VAULT_NONE ? UI_NOVAULT : UI_LOCK;
}

void ui_lock(void)
{
  ui_settings_commit(true);  /* pending changes from the settings screen */
  vault_lock();
  ui_vault_on_lock();
  ui_gen_wipe();
  ui_backup_wipe();
  ui_pin_cancel();
  ui_go(home(), true);       /* FULL: clears ghosts of secrets */
}

static void unlock_flow(ui_screen_t after)
{
  if (vault_state() == VAULT_UNLOCKED) {
    if (after == UI_TOTP) ui_vault_open_totp(); else ui_go(UI_LIST, false);
  } else if (vault_state() == VAULT_LOCKED) {
    ui_pin_start(PIN_UNLOCK, after);
  } else {
    ui_go(UI_NOVAULT, false);
  }
}

void ui_event(const button_evt_t *e)
{
  u.last_input_ms = HAL_GetTick();
  power_note_activity();
  if (u.screen == UI_SLEEP) {                /* a button before Standby: stay awake */
    u.sleep_now = false;
    if (e->type == BTN_EVT_SHORT) ui_go(home(), false);
    return;
  }

  /* Right chord (B3 + B4) locks from anywhere while unlocked. */
  if (e->type == BTN_EVT_CHORD && e->mask == (BUTTON_MASK(3) | BUTTON_MASK(4)) &&
      vault_state() == VAULT_UNLOCKED && u.screen != UI_PIN) {
    ui_lock();
    return;
  }
  bool shortp = (e->type == BTN_EVT_SHORT);
  switch (u.screen) {
    case UI_BOOT:
      if (shortp && e->button == 4) unlock_flow(UI_LIST);
      break;
    case UI_LOCK:
      if (shortp && e->button == 4) unlock_flow(UI_LIST);
      if (shortp && e->button == 3) unlock_flow(UI_TOTP);
      break;
    case UI_NOVAULT:
    case UI_WIPED:
      if (shortp && e->button == 4) ui_pin_start(PIN_CREATE1, UI_LIST);
      break;
    case UI_DENIED:
      if (shortp && e->button == 4) ui_pin_start(PIN_UNLOCK, UI_LIST);
      if (shortp && e->button == 3) ui_go(UI_LOCK, true);
      break;
    case UI_MESSAGE:
      if (shortp && e->button == 4) ui_go(u.msg_next, false);
      break;
    case UI_PIN:
      ui_pin_event(e);
      break;
    case UI_MENU:
      ui_menu_event(e);
      break;
    case UI_SETTINGS:
      ui_settings_event(e);
      break;
    case UI_ABOUT:
      ui_about_event(e);
      break;
    case UI_LINK:
      ui_link_event(e);
      break;
    case UI_BACKUP:
      ui_backup_event(e);
      break;
    case UI_GEN:
    case UI_GENOPT:
      ui_gen_event(u.screen, e);
      break;
    default:
      ui_vault_event(u.screen, e);
      break;
  }
}

/* ------------------------------------------------------------------ */

/* Sleep: only while the vault is not open, on a resting screen, after the
 * sleep timeout without buttons, console lines or companion frames, and
 * when nothing else is running. */
static bool may_sleep(void)
{
  uint32_t sleep_s = settings_sleep_s[u.set.sleep];
  bool screen_ok = u.screen == UI_LOCK || u.screen == UI_NOVAULT || u.screen == UI_WIPED || u.screen == UI_DENIED;
  if (vault_state() == VAULT_UNLOCKED || !screen_ok) return false;
  if (!u.sleep_now && (sleep_s == 0u || power_idle_ms() < sleep_s * 1000u)) return false;
  return !display_busy() && !display_restoring() && !usb_kbd_busy();
}

static void enter_standby(void)
{
  console_printf("[power] standby (sleep screen refreshed in %lu ms), BTN4 wakes\n",
                 (unsigned long)epd_last_refresh_ms());
  usb_stop();                               /* clean detach from the host */
  (void)display_sleep();                    /* panel keeps the image without power */
  leds_set(LED_RED, LED_OFF);
  leds_set(LED_BLUE, LED_OFF);
  leds_poll();
  HAL_Delay(30);                            /* UART drains, USB detach seen by the host */
  power_enter_standby();
}

void ui_sleep_now(void)
{
  u.sleep_now = true;
}

uint16_t ui_sleep_timeout(void) { return settings_sleep_s[u.set.sleep]; }

void ui_set_sleep(uint16_t seconds)
{
  uint8_t i = 0;
  for (uint8_t k = 0; k < SETTINGS_SLEEP_COUNT; k++) {
    if (settings_sleep_s[k] <= seconds) i = k;
  }
  u.set.sleep = i;
  ui_settings_mark();
  (void)ui_settings_commit(true);
}

void ui_tick(void)
{
  uint32_t now = HAL_GetTick();

  if (may_sleep()) {
    ui_go(UI_SLEEP, true);
    return;
  }
  if (u.screen == UI_SLEEP && !display_busy() && (now - u.entered_ms) > 500u) {
    enter_standby();
  }

  if (u.screen == UI_BOOT && (now - u.entered_ms) > BOOT_SHOW_MS && !display_busy()) {
    ui_go(home(), true);     /* FULL: a PARTIAL left a ghost of the boot log behind */
  }
  if (u.screen == UI_MESSAGE && u.msg_ms != 0u && (now - u.entered_ms) > u.msg_ms) {
    ui_go(u.msg_next, false);
  }
  if (u.screen == UI_LOCK) {
    bool valid;
    uint32_t t = ui_now_unix(&valid);
    bool minute = valid && (uint32_t)((int32_t)t + (int32_t)u.set.tz_min * 60) / 60u != u.drawn_minute;
    if ((minute || usb_is_configured() != u.drawn_usb) && !display_busy()) {
      ui_redraw();
    }
  }
  uint32_t autolock_s = settings_autolock_s[u.set.autolock];
  if (vault_state() == VAULT_UNLOCKED && autolock_s != 0u &&
      (now - u.last_input_ms) > autolock_s * 1000u && !usb_kbd_busy()) {
    ui_lock();
  }
  ui_vault_tick(u.screen);
  ui_backup_tick();
  ui_anim_poll();
}

void ui_init(bool crypto_ok)
{
  memset(&u, 0, sizeof(u));
  u.crypto_ok = crypto_ok;
  ui_settings_load();
  u.last_input_ms = HAL_GetTick();
  make_fingerprint();
  buttons_set_double_mask(0);          /* no double clicks in the UI: instant SHORT */
  display_set_renderer(ui_render, ui_wants_full);
  if (power_woke_from_standby()) {
    /* The panel still shows the sleep screen: use it as the old image and
     * go straight to the lock screen with a fast PARTIAL refresh. */
    u.screen = UI_SLEEP;
    display_prime_shown();
    ui_go(home(), false);
  } else {
    ui_go(UI_BOOT, true);
  }
}

/* ------------------------------------------------------------------ */
/* Settings                                                            */

settings_t *ui_settings(void) { return &u.set; }

void ui_settings_load(void)
{
  (void)settings_unpack(vault_settings(), &u.set);
  u.set_dirty = false;
  ui_gen_reload_options();
  update_leds();
}

void ui_settings_mark(void)
{
  u.set_dirty = true;
  update_leds();
}

bool ui_settings_commit(bool store)
{
  update_leds();
  if (!store || !u.set_dirty) return true;
  if (vault_state() == VAULT_NONE) return true;       /* kept in RAM until a vault exists */
  if (vault_save_settings(settings_pack(&u.set)) != VAULT_OK) return false;
  u.set_dirty = false;
  return true;
}

bool ui_settings_dirty(void) { return u.set_dirty; }

void ui_set_geek(bool geek) { u.set.geek = geek; ui_settings_mark(); (void)ui_settings_commit(true); ui_go(u.screen, false); }
bool ui_geek(void) { return u.set.geek; }
bool ui_set_tz(int16_t minutes)
{
  if (minutes < SETTINGS_TZ_MIN || minutes > SETTINGS_TZ_MAX || minutes % SETTINGS_TZ_STEP_MIN != 0) return false;
  u.set.tz_min = minutes;
  ui_settings_mark();
  (void)ui_settings_commit(true);
  ui_redraw();
  return true;
}
int16_t ui_tz(void) { return u.set.tz_min; }
void ui_set_autolock(uint16_t seconds)
{
  uint8_t i = 0;                                       /* largest step <= seconds (0 = off) */
  for (uint8_t k = 0; k < SETTINGS_AUTOLOCK_COUNT; k++) {
    if (settings_autolock_s[k] <= seconds) i = k;
  }
  u.set.autolock = i;
  ui_settings_mark();
  (void)ui_settings_commit(true);
}
uint16_t ui_autolock(void) { return settings_autolock_s[u.set.autolock]; }
void ui_set_leds(bool on) { u.set.leds = on; ui_settings_mark(); (void)ui_settings_commit(true); }
bool ui_leds(void) { return u.set.leds; }
const char *ui_screen_name(void) { return screen_names[u.screen]; }
bool ui_open_entry(uint16_t id)
{
  if (vault_state() != VAULT_UNLOCKED) return false;
  ui_vault_open_entry(id);
  return true;
}

void ui_refresh_entries(void) { ui_vault_mark_dirty(); ui_redraw(); }

bool ui_open_backup(void)
{
  if (vault_state() != VAULT_UNLOCKED) return false;
  ui_backup_open();
  return true;
}

void ui_debug_grid(char out[17])
{
  out[0] = '\0';
  if (u.screen == UI_PIN) ui_pin_debug_grid(out);
}
