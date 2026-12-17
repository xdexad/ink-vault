/* UI core: screen switching, refresh requests, timers, auto-lock and the
 * system screens (boot, lock, setup, wrong PIN, wiped, message).
 * Layouts follow the e-paper design mockups (strict and geek sheets). */
#include "cycles.h"
#include "kconfirm.h"
#include "ui.h"
#include "boot_dfu.h"

#include <stdio.h>
#include <string.h>

#include "console.h"
#include "crypto.h"
#include "devfp.h"
#include "display.h"
#include "epd_ssd1680.h"
#include "fp_art.h"
#include "ivg_decode.h"
#include "leds.h"
#include "link_fill.h"
#include "link_secure.h"
#include "main.h"
#include "power.h"
#include "rtc_clock.h"
#include "settings.h"
#include "tamp.h"
#include "ui_internal.h"
#include "usb.h"
#include "vault.h"
#include "version.h"
#include "vlog.h"
#if INKVAULT_GAMES
#include "games.h"
#endif

_Static_assert(DEVFP_LEN == FP_ART_LEN, "fingerprint length");

#define BOOT_SHOW_MS       3000u
#define USB_LOST_LOCK_MS   1500u   /* the host is gone this long -> lock */

static const char *const screen_names[] = {
  "boot", "lock", "setup", "pin", "denied", "wiped", "list", "entry", "totp", "confirm", "message",
  "menu", "gen", "genopt", "settings", "sleep", "about", "link", "backup", "history", "idle", "qr", "game",
  "pairs",
  "pwcheck", "update", "drive", "focus",
};
/* one name per screen: a missing one would be a NULL handed to printf */
_Static_assert(sizeof(screen_names) / sizeof(screen_names[0]) == UI_SCREEN_COUNT, "a name for every ui screen");

static struct {
  ui_screen_t screen;
  bool full_pending;
  bool crypto_ok;
  settings_t set;            /* persistent settings (vault state record) */
  bool set_dirty;            /* changed, not stored yet */
  bool sleep_now;            /* console: sleep without waiting for the timeout */
  bool update_hold;          /* console `ui update show`: draw the update screen, do not restart */
  bool idle_now;             /* console: idle screen without waiting for the timeout */
  bool drawn_usb;            /* USB state shown on the lock screen */
  uint32_t entered_ms;
  uint32_t last_input_ms;
  uint32_t drawn_minute;
  char fp_line[4 + FP_CODE_SIZE];   /* "fp 7K3Q-9XAB" */
  uint32_t fp_pattern;
  /* message screen */
  char msg_title[22];
  char msg[3][22];
  ui_screen_t msg_next;
  uint32_t msg_ms;
  ivg_asset_id_t msg_anim;   /* IVG_ASSET_COUNT = none */
  bool msg_still;            /* msg_anim is a still picture in colour, shown with a FULL refresh */
} u;

/* Host status from the paired app (numbers and a fixed notice code only). */
#define HOST_STALE_MS     30000u   /* no packet for this long: "--" */
#define HOST_REDRAW_MS    10000u   /* at most one redraw for changed numbers per 10 s */
#define HOST_LOCK_STALE_MS 120000u /* lock screen: "--" after 2 min without a status (or USB loss) */
#define HOST_LOCK_REDRAW_MS 30000u /* lock screen: at most one redraw per 30 s (fast refresh) */
static struct {
  bool have;
  uint8_t cpu, ram;              /* 0..100, 255 = unknown */
  uint32_t t_ms;                 /* last packet */
  uint8_t code;                  /* notice code 1..5, 0 = nothing new */
  uint32_t code_unix;            /* when it arrived (local time shown) */
  bool code_time_valid;
  uint8_t drawn_cpu, drawn_ram;
  bool drawn_stale;
  uint32_t drawn_ms;
} hs;

static bool host_fresh_for(ui_screen_t s, uint32_t now);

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
  display_set_full_mode(u.set.full_refresh);          /* applied together with every settings change */
  display_set_invert(u.set.dark);
  bool unlocked = (vault_state() == VAULT_UNLOCKED);
  leds_set(LED_BLUE, !u.set.leds ? LED_OFF : unlocked ? LED_ON : LED_HEARTBEAT);
  /* the red typing warning blinks even with the LEDs switched off */
  leds_set(LED_RED, u.screen == UI_CONFIRM ? LED_BLINK_SLOW : LED_OFF);
}

void ui_go(ui_screen_t s, bool full)
{
  /* The panel cleaning covers the screen: anything but the passive screens (lock, idle, the settings it was
   * started from) is something the owner must see, e.g. a request from the computer. */
  if (display_restoring() && s != UI_LOCK && s != UI_IDLE && s != UI_SETTINGS && s != UI_NOVAULT) {
    display_restore_stop();
  }
  if (full) console_printf("[ui] FULL asked: %s -> %s\n", screen_names[u.screen], screen_names[s]);
  u.screen = s;
  u.entered_ms = HAL_GetTick();
  if (full) u.full_pending = true;
  ui_anim_reset();
  update_leds();
  display_request(false);
}

/* Same as ui_go, but with the fast B/W cleanup (~1.6 s): used where a secret may have been on the
 * screen. The ~21 s three-colour FULL is kept for boot, lock and sleep. */
void ui_go_clean(ui_screen_t s)
{
  ui_go(s, false);
  display_request_clean();
}

void ui_redraw(void)
{
  display_request(false);
}

void ui_set_agent(uint8_t level)
{
  static int8_t last = -1;
  ui_draw_set_agent(level);
  if (last != (int8_t)level) {
    last = (int8_t)level;
    ui_redraw();
  }
}

ui_screen_t ui_message_next(void)
{
  return u.msg_next == UI_MESSAGE ? UI_LIST : u.msg_next;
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
  u.msg_next = next == UI_MESSAGE ? ui_message_next() : next;   /* never back to itself */
  u.msg_ms = ms;
  u.msg_still = false;
  ui_go(UI_MESSAGE, false);
}

void ui_message_still(ivg_asset_id_t img, const char *title, const char *l1, const char *l2, const char *l3,
                      ui_screen_t next, uint32_t ms)
{
  ui_message_anim(img, title, l1, l2, l3, next, ms);
  u.msg_still = true;
  u.full_pending = true;                                   /* the red of the picture needs a FULL refresh */
  console_printf("[ui] FULL asked: %s still\n", title ? title : "message");
}

static void local_time(uint32_t unix_s, rtc_datetime_t *dt)
{
  rtc_unix_to_datetime((uint32_t)((int32_t)unix_s + (int32_t)u.set.tz_min * 60), dt);
}

bool ui_local_now(rtc_datetime_t *dt)
{
  return ui_local_at(0u, dt);
}

bool ui_local_at(uint32_t later_s, rtc_datetime_t *dt)
{
  bool valid;
  uint32_t t = ui_now_unix(&valid);
  if (valid) local_time(t + later_s, dt);
  return valid;
}

/* Device fingerprint: the kernel derives it from the hardware unique key (devfp.c), so a
 * look-alike board cannot compute it from anything readable over SWD; only the 5 public
 * bytes come out. */
static void make_fingerprint(void)
{
  uint8_t fp[DEVFP_LEN];
  if (devfp_get(fp)) {
    char code[FP_CODE_SIZE];
    fp_code(fp, code);
    snprintf(u.fp_line, sizeof(u.fp_line), "fp %s", code);
    u.fp_pattern = fp_pattern(fp);
  } else {
    snprintf(u.fp_line, sizeof(u.fp_line), "fp ----");
    u.fp_pattern = 0;
  }
}

const char *ui_fp_line(void)
{
  if (u.fp_pattern == 0u) make_fingerprint();         /* SAES/HASH failed at boot: try again */
  return u.fp_line;
}

void ui_fp_block(int y, const char *caption)
{
  const int cell = 6, box = FP_BLOCK_H;               /* 5 cells of 6 px, 1 px white gap, 1 px frame */
  _Static_assert(FP_BLOCK_H == FP_GRID * 6 + 4, "fingerprint block height");
  if (u.fp_pattern == 0u) make_fingerprint();         /* SAES/HASH failed at boot: try again */
  int tw = ui_text_w(u.fp_line, UF_12);
  if (ui_text_w(caption, UF_12) > tw) tw = ui_text_w(caption, UF_12);
  int x = (UI_W - (box + 6 + tw)) / 2;
  gfx_rect(x, y, box, box, GFX_BLACK);
  for (int r = 0; r < FP_GRID; r++) {
    for (int c = 0; c < FP_GRID; c++) {
      if (fp_cell(u.fp_pattern, r, c)) gfx_fill_rect(x + 2 + c * cell, y + 2 + r * cell, cell, cell, GFX_BLACK);
    }
  }
  ui_text(x + box + 6, y + 4, u.fp_line, UF_12, GFX_BLACK);
  ui_text(x + box + 6, y + 18, caption, UF_12, GFX_BLACK);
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

  ui_status_bar("boot", "v" FW_VERSION_SHORT, false);
  int y = UI_TOP + 2;
  ui_text(UI_MARGIN, y, "STM32C5A3", UF_12, GFX_BLACK);
  ui_text(UI_MARGIN, y + 12, "M33 @144MHz", UF_12, GFX_BLACK);
  snprintf(line, sizeof(line), "uid %08lX..", (unsigned long)uid[2]);
  ui_text(UI_MARGIN, y + 24, line, UF_12, GFX_BLACK);
  if (u.set.geek) ui_asset(IVG_VIX_HEAD, IVG_VIX_HEAD_HAPPY, 84, y, full, false);
  else ui_logo(IVG_LOGO_DROP_SMALL, 98, y, full);      /* boot self-test list, ink drop top right */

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

  /* Acknowledgement above the soft keys (red only on a three-colour FULL refresh). */
  y = UI_BOTTOM - 39;
  ui_text_center(y, "with thanks to", UF_12, full ? GFX_RED : GFX_BLACK);
  ui_text_center(y + 13, "STMicroelectronics", UF_12, GFX_BLACK);
  ui_text_center(y + 26, "Elektor", UF_12, GFX_BLACK);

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
    ui_vix_lock(100, 112);                        /* snow in winter, stars at New Year */
    ui_fp_block(180, "is it yours?");             /* device fingerprint: 180..213 */
    y = 218;
  } else {
    ui_logo(IVG_LOGO_DROP, 49, y, full);                 /* lock (strict mode), ink drop */
    ui_fp_block(y + 44, "is it yours?");          /* device fingerprint: 132..165 */
    y += 82;
  }
  ui_hline_dotted(UI_MARGIN, y, UI_W - 2 * UI_MARGIN);
  if (ui_focus_running()) {                           /* the focus timer instead of the computer's numbers */
    char fs[16];
    ui_focus_short(fs, sizeof(fs));
    gfx_rect(UI_MARGIN - 2, y + 5, UI_W - 2 * UI_MARGIN + 4, 17, GFX_BLACK);
    ui_text_center(y + 8, fs, UF_12, GFX_BLACK);
  } else if (u.set.host_info && hs.have) {            /* framed, fixed labels, numbers only */
    bool fresh = host_fresh_for(UI_LOCK, HAL_GetTick());
    char c[4] = "--", r[4] = "--", s2[24];
    if (fresh && hs.cpu <= 100u) snprintf(c, sizeof(c), "%u", hs.cpu);
    if (fresh && hs.ram <= 100u) snprintf(r, sizeof(r), "%u", hs.ram);
    snprintf(s2, sizeof(s2), "cpu %s%%  ram %s%%", c, r);
    gfx_rect(UI_MARGIN - 2, y + 5, UI_W - 2 * UI_MARGIN + 4, 17, GFX_BLACK);
    ui_text_center(y + 8, s2, UF_12, GFX_BLACK);
    hs.drawn_cpu = hs.cpu;
    hs.drawn_ram = hs.ram;
    hs.drawn_stale = !fresh;
    hs.drawn_ms = HAL_GetTick();
  } else {
    ui_text_center(y + 8, "offline " UI_SYM_MIDDOT " sealed", UF_12, GFX_BLACK);
  }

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
  ui_text(UI_MARGIN, 121, "3 wrong PINs will", UF_12, GFX_BLACK);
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
    ui_logo(IVG_LOGO_DROP, 49, y, false);                /* sleep, ink drop (drawn without red) */
    y += 52;
  }
  ui_text_center(y, "InkVault", UF_20B, GFX_BLACK);
  ui_text_center(y + 28, "asleep. screen", UF_12, GFX_BLACK);
  ui_text_center(y + 41, "holds no secrets", UF_12, GFX_BLACK);
  ui_text_center(y + 76, "press B4 to wake", UF_12, GFX_BLACK);
}

static void lock_all(bool commit_settings);

/* Firmware update: what the e-paper keeps showing while the chip waits in ST's USB bootloader. The panel
 * holds the picture without power, so this screen stays until the new firmware (or a power cycle) starts. */
static void render_update(void)
{
  ui_status_bar("firmware update", NULL, false);
  int y = UI_TOP + 6;
  ui_text_center(y, "UPDATE", UF_20B, GFX_BLACK);
  ui_text_center(y + 22, "MODE", UF_20B, GFX_BLACK);
  y += 52;
  ui_text_center(y, "ready for new", UF_12, GFX_BLACK);
  ui_text_center(y + 13, "firmware over USB", UF_12, GFX_BLACK);
  ui_text_center(y + 26, "(signed images only)", UF_12, GFX_BLACK);
  y += 46;
  ui_hline_dotted(UI_MARGIN, y, UI_W - 2 * UI_MARGIN);
  ui_text_center(y + 8, "vault locked,", UF_12, GFX_BLACK);
  ui_text_center(y + 21, "kept as it is", UF_12, GFX_BLACK);
  ui_text_center(y + 40, "now: v" FW_VERSION, UF_12, GFX_BLACK);
  ui_text_center(y + 53, ui_fp_line(), UF_12, GFX_BLACK);
  y += 72;
  ui_hline_dotted(UI_MARGIN, y, UI_W - 2 * UI_MARGIN);
  ui_text_center(y + 8, "send it from the", UF_12, GFX_BLACK);
  ui_text_center(y + 21, "computer; power off", UF_12, GFX_BLACK);
  ui_text_center(y + 34, "to cancel", UF_12, GFX_BLACK);
}

void ui_update_show(void)
{
  lock_all(true);
  u.update_hold = true;
  ui_go(UI_UPDATE, true);
}

void ui_update_start(void)
{
  u.update_hold = false;
  lock_all(true);            /* keys and decrypted values wiped, typing and fills stopped */
  console_puts("[ui] firmware update: vault locked; USB DFU after the screen refresh\n");
  ui_go(UI_UPDATE, true);
}

/* Idle screen: the vault is still unlocked, but nothing on the panel tells what was open
 * (no entry, no request, no secret). Host CPU/RAM bars and the newest notice code from the
 * app (fixed texts, never an entry or a site). Any key goes back to the entry list, B3 locks. */
static const char *const host_titles[6] = { "nothing new", "fill done", "fill blocked", "clock synced",
                                            "entry expires", "backup due" };
static const char *const host_hints[6] = { "", "see history", "see history", "from host", "open the app",
                                           "back up now" };

static void host_bar(int y, const char *label, uint8_t pct, bool stale)
{
  char s[8];
  ui_text(4, y, label, UF_12, GFX_BLACK);
  gfx_rect(28, y + 2, 64, 8, GFX_BLACK);
  if (!stale && pct <= 100u) {
    gfx_fill_rect(30, y + 4, (pct * 60 + 50) / 100, 4, GFX_BLACK);
    snprintf(s, sizeof(s), "%u%%", pct);
  } else {
    snprintf(s, sizeof(s), "--");
  }
  ui_text(125 - ui_text_w(s, UF_12), y, s, UF_12, GFX_BLACK);
}

static void render_idle(bool full)
{
  (void)full;
  bool valid;
  uint32_t t = ui_now_unix(&valid);
  char s[32];
  char fs[16] = "idle";
  if (ui_focus_running()) ui_focus_short(fs, sizeof(fs));
  ui_status_bar("inkvault", fs, false);
  bool page = ui_host_page_active();
  if (valid) {
    rtc_datetime_t dt;
    local_time(t, &dt);
    snprintf(s, sizeof(s), "%02u:%02u", dt.hour, dt.min);
    if (page && u.set.geek) ui_text(6, 19, s, UF_24B, GFX_BLACK);   /* Vix sits right of it */
    else ui_text_center(page ? 19 : 22, s, page ? UF_24B : UF_32B, GFX_BLACK);
    u.drawn_minute = (uint32_t)((int32_t)t + (int32_t)u.set.tz_min * 60) / 60u;
  }
  if (page) {                                   /* the computer's page instead of the fox and the host bars */
    ui_host_page_render(46, 224);
    const char *w = u.set.geek ? ui_vix_page_line() : NULL;
    if (u.set.geek) ui_vix_page_head(84, 13);   /* reads the page: worried by a full or failed gauge */
    ui_text_center(228, w ? w : "other keys: continue", UF_12, GFX_BLACK);
    ui_key_t k[5] = { K_NONE, K_NONE, K_NONE, { "LOCK", UK_NORMAL, -1 }, { "OPEN", UK_NORMAL, -1 } };
    if (u.set.geek) k[1] = (ui_key_t){ "POKE", UK_NORMAL, -1 };
    ui_softkeys(k);
    return;
  }
  if (u.set.geek) ui_vix_idle(44, 60);    /* the face, hat and props follow the clock and the season */
  else ui_logo(IVG_LOGO_DROP_SMALL, 54, 62, false);
  ui_text_center(98, u.set.geek ? ui_vix_idle_line() : "screen idle", UF_14B, GFX_BLACK);
  ui_text_center(114, "vault still open", UF_12, GFX_BLACK);
  char a[12];
  settings_seconds_str(settings_autolock_s[u.set.autolock], a, sizeof(a));
  snprintf(s, sizeof(s), "auto-lock: %s", a);
  ui_text_center(126, s, UF_12, GFX_BLACK);

  if (u.set.host_info) {
    bool stale = !hs.have || (HAL_GetTick() - hs.t_ms) > HOST_STALE_MS;
    (void)ui_field(140, "host");
    host_bar(154, "cpu", hs.cpu, stale || hs.cpu > 100u);
    host_bar(168, "ram", hs.ram, stale || hs.ram > 100u);
    hs.drawn_cpu = hs.cpu;
    hs.drawn_ram = hs.ram;
    hs.drawn_stale = stale;
    hs.drawn_ms = HAL_GetTick();
    (void)ui_field(184, "notice");
    uint8_t c = hs.code <= 5u ? hs.code : 0u;
    if (c == 0u) {
      ui_text(4, 198, host_titles[0], UF_12, GFX_BLACK);
    } else {
      bool warn = (c == 2u || c == 4u || c == 5u);
      if (warn) {
        gfx_fill_rect(4, 198, 9, 12, GFX_BLACK);
        ui_text(6, 198, "!", UF_12, GFX_WHITE);
      }
      ui_text(warn ? 16 : 4, 198, host_titles[c], UF_12, GFX_BLACK);
      if (hs.code_time_valid) {
        rtc_datetime_t dt;
        local_time(hs.code_unix, &dt);
        snprintf(s, sizeof(s), "%02u:%02u " UI_SYM_MIDDOT " %s", dt.hour, dt.min, host_hints[c]);
      } else {
        snprintf(s, sizeof(s), "%s", host_hints[c]);
      }
      ui_text(4, 211, s, UF_12, GFX_BLACK);
    }
  }
  ui_text_center(228, "other keys: continue", UF_12, GFX_BLACK);
  ui_key_t k[5] = { K_NONE, K_NONE, K_NONE, { "LOCK", UK_NORMAL, -1 }, { "OPEN", UK_NORMAL, -1 } };
  if (u.set.geek) k[1] = (ui_key_t){ "POKE", UK_NORMAL, -1 };   /* B1 pokes Vix (ui_vix.c) */
  ui_softkeys(k);
  ui_peek_render();                             /* the fox at the screen's edge, now and then (geek theme) */
}

/* Fresh numbers for a screen: idle / list 30 s; lock screen 2 min and only while USB is up. */
static bool host_fresh_for(ui_screen_t s, uint32_t now)
{
  if (!u.set.host_info || !hs.have) return false;
  if (s == UI_LOCK) return usb_is_configured() && (now - hs.t_ms) <= HOST_LOCK_STALE_MS;
  return (now - hs.t_ms) <= HOST_STALE_MS;
}

/* Host status (link_vault.c checked it: unlocked, setting on, values in range, rate limit). Never touches
 * last_input_ms / entered_ms: a status packet is not activity. Redraws only the idle screen. */
bool ui_static(void)
{
  return u.screen == UI_IDLE || u.screen == UI_LOCK || u.screen == UI_LIST || u.screen == UI_MENU;
}

uint8_t ui_host_notice(void)
{
  return u.set.host_info ? hs.code : 0u;
}

void ui_host_status(uint8_t cpu, uint8_t ram, uint8_t code)
{
  uint32_t now = HAL_GetTick();
  hs.have = true;
  hs.cpu = cpu;
  hs.ram = ram;
  hs.t_ms = now;
  if (code != 0u) {
    hs.code = code;
    hs.code_unix = ui_now_unix(&hs.code_time_valid);
  }
  if ((u.screen != UI_IDLE && u.screen != UI_LIST && u.screen != UI_LOCK) || !u.set.host_info || display_busy()) return;
  int dc = (int)cpu - (int)hs.drawn_cpu, dr = (int)ram - (int)hs.drawn_ram;
  bool moved = dc >= 5 || dc <= -5 || dr >= 5 || dr <= -5 || hs.drawn_stale;
  uint32_t gap = (u.screen == UI_LOCK) ? HOST_LOCK_REDRAW_MS : HOST_REDRAW_MS;
  if ((code != 0u && u.screen == UI_IDLE) || (moved && (now - hs.drawn_ms) >= gap)) ui_redraw();
}

/* The list screen's status bar shows the latest numbers too (no notices there).
 * false = host info off, nothing received or older than 30 s. Marks them as drawn. */
bool ui_host_numbers(uint8_t *cpu, uint8_t *ram)
{
  bool fresh = u.set.host_info && hs.have && (HAL_GetTick() - hs.t_ms) <= HOST_STALE_MS;
  hs.drawn_stale = !fresh;
  if (!fresh) return false;
  hs.drawn_cpu = hs.cpu;
  hs.drawn_ram = hs.ram;
  hs.drawn_ms = HAL_GetTick();
  *cpu = hs.cpu;
  *ram = hs.ram;
  return true;
}

static void host_idle_tick(uint32_t now)
{
  if ((u.screen != UI_IDLE && u.screen != UI_LIST && u.screen != UI_LOCK) || !u.set.host_info || display_busy()) return;
  if (u.screen == UI_LOCK && !hs.have) return;               /* nothing shown yet: no redraw */
  bool stale = !host_fresh_for(u.screen, now);
  if (stale != hs.drawn_stale) ui_redraw();
}

static void render_message(void)
{
  int y = 100;
  ui_status_bar(u.msg_title, NULL, u.set.geek);
  if (u.set.geek && u.msg_anim < IVG_ASSET_COUNT && u.msg_still) {
    uint16_t w = 0, h = 0;
    (void)ivg_image_size(ivg_assets[u.msg_anim].data, ivg_assets[u.msg_anim].size, &w, &h);
    ui_asset(u.msg_anim, 0, (UI_W - (int)w) / 2, 20 + (100 - (int)h) / 2, true, false);
    y = 128;
  } else if (u.set.geek && u.msg_anim < IVG_ASSET_COUNT) {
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

static uint16_t draw_max_us[UI_SCREEN_COUNT];   /* slowest frame per screen ('ui draw') */

static void ui_render_screen(bool full);

static void ui_render(bool full)
{
  uint32_t c0 = cycles_now();
  ui_screen_t sc = u.screen;
  ui_render_screen(full);
  uint32_t us = (cycles_now() - c0) / (SystemCoreClock / 1000000u);
  if (us > draw_max_us[sc]) draw_max_us[sc] = (uint16_t)(us > 0xFFFFu ? 0xFFFFu : us);
}

void ui_print_draw_times(void)
{
  console_puts("draw max per screen (us):");
  for (int i = 0; i < UI_SCREEN_COUNT; i++) {
    if (draw_max_us[i]) console_printf(" %s %u", screen_names[i], (unsigned)draw_max_us[i]);
  }
  console_puts("\n");
}

static void ui_render_screen(bool full)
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
    case UI_UPDATE:  render_update();     break;
    case UI_IDLE:    render_idle(full);   break;
    case UI_QR:      ui_qr_render(full);  break;
#if INKVAULT_GAMES
    case UI_GAME:    games_render(full); break;
#endif
    case UI_MENU:    ui_menu_render(full); break;
    case UI_SETTINGS: ui_settings_render(full); break;
    case UI_ABOUT:   ui_about_render(full); break;
    case UI_DRIVE:   ui_drive_render(full); break;
    case UI_FOCUS:   ui_focus_render(full); break;
    case UI_HISTORY: ui_history_render(full); break;
#if INKVAULT_SECURE_LINK
    case UI_PAIRS:   ui_pairs_render(full); break;
#endif
    case UI_PWCHECK: ui_pwcheck_render(full); break;
    case UI_LINK:    ui_link_render(full); break;
    case UI_BACKUP:  ui_backup_render(full); break;
    case UI_GEN:
    case UI_GENOPT:  ui_gen_render(u.screen, full); break;
    default:         ui_vault_render(u.screen, full); break;
  }
  if (ui_band()) gfx_fill_rect(0, 0, UI_W, (int)KBAND_ROWS, GFX_BLACK);   /* the kernel's band goes here */
}

bool ui_band(void)
{
  return (kconfirm_status() & 1u) != 0u;
}

/* A list rebuild runs in slices from ui_tick: the frame is drawn once it is complete. */
static bool ui_render_ready(void)
{
  return !ui_vault_building();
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

/* A weaker-settings confirmation does not outlive the settings screen (lock, idle screen). */
static void settings_confirm_drop(void)
{
  uint32_t ks = kconfirm_status();
  if ((ks & 1u) != 0u && ((ks >> 8) & 0xFFu) == (uint32_t)KC_OP_SETTINGS) kconfirm_cancel();
}

static void lock_all(bool commit_settings)
{
  settings_confirm_drop();
  hs.code = 0;                 /* notices end with the session */
  hs.have = false;
  ui_qr_wipe();
#if INKVAULT_GAMES
  games_stop();
#endif
  if (commit_settings) ui_settings_commit(true);  /* pending changes from the settings screen */
  vault_lock();
  usb_kbd_abort();           /* nothing more is typed after a lock ... */
  link_fill_cancel();        /* ... and an active fill ends now (its value is wiped), not at the next poll */
  ui_vault_on_lock();
  ui_vix_forget();
  ui_gen_wipe();
  ui_backup_wipe();
  ui_pin_cancel();
  ui_go(home(), true);       /* FULL: clears ghosts of secrets */
}

void ui_lock(void)
{
  lock_all(true);
}

/* Supply drop: the same lock, without a flash write (pending settings are dropped). */
void ui_lock_power(void)
{
  lock_all(false);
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
  /* Poking Vix is play, not use: the auto-lock keeps counting and the notice stays. */
  if (u.screen == UI_IDLE && u.set.geek && e->type == BTN_EVT_SHORT && e->button == 1 && ui_vix_poke()) return;
  u.last_input_ms = HAL_GetTick();
  hs.code = 0;                               /* a notice is cleared by any key */
  power_note_activity();
  if (u.screen == UI_UPDATE) {               /* on its way into the USB bootloader; with `ui update show` any key leaves */
    if (u.update_hold && e->type == BTN_EVT_SHORT) { u.update_hold = false; ui_go(home(), true); }
    return;
  }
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
    case UI_QR:
      ui_qr_event(e);
      break;
#if INKVAULT_GAMES
    case UI_GAME:
      games_event(e);
      break;
#endif
    case UI_IDLE:                              /* any key continues; B3 locks */
      if (shortp && e->button == 3) ui_lock();
      else if (shortp) unlock_flow(UI_LIST);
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
    case UI_DRIVE:
      ui_drive_event(e);
      break;
    case UI_FOCUS:
      ui_focus_event(e);
      break;
    case UI_HISTORY:
      ui_history_event(e);
      break;
#if INKVAULT_SECURE_LINK
    case UI_PAIRS:
      ui_pairs_event(e);
      break;
#endif
    case UI_PWCHECK:
      ui_pwcheck_event(e);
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
  if (vault_state() == VAULT_UNLOCKED || !screen_ok || ui_focus_running()) return false;
  if (!u.sleep_now && (sleep_s == 0u || power_idle_ms() < sleep_s * 1000u)) return false;
  return !display_busy() && !display_restoring() && !usb_kbd_busy();
}

/* Idle screen: after the idle timeout without a button and without a new screen (a request
 * from the computer opens its own screen and restarts the count), on any screen that may show
 * something about the vault. Never while typing, during a fill or on a request screen (those
 * end by their own 60 s timeout). Separate from the auto-lock, which keeps running. */
static bool may_idle(uint32_t now)
{
  uint32_t idle_s = settings_idle_s[u.set.idle];
  switch (u.screen) {
    case UI_BOOT: case UI_LOCK: case UI_NOVAULT: case UI_DENIED: case UI_WIPED:
    case UI_SLEEP: case UI_IDLE: case UI_LINK: case UI_UPDATE:
    case UI_FOCUS:           /* nothing of the vault on it, and it is a screen to leave up */
      u.idle_now = false;
      return false;
    default: break;
  }
  if (!u.idle_now) {
    uint32_t last = u.last_input_ms;
    if ((int32_t)(u.entered_ms - last) > 0) last = u.entered_ms;
    if (idle_s == 0u || (now - last) < idle_s * 1000u) return false;
  }
  return !display_busy() && !usb_kbd_busy() && !link_fill_active();
}

static void go_idle(void)
{
  console_printf("[ui] idle screen (%s, after %u s)\n", screen_names[u.screen], settings_idle_s[u.set.idle]);
  u.idle_now = false;
  if (u.screen == UI_SETTINGS) {
    settings_confirm_drop();
    (void)ui_settings_commit(true);
  }
  if (u.screen == UI_GEN || u.screen == UI_GENOPT) ui_gen_wipe();
  if (u.screen == UI_BACKUP) ui_backup_wipe();
  ui_vault_hide_secrets();
  ui_pin_cancel();
  if (vault_state() == VAULT_UNLOCKED) {
    if (u.set.geek) ui_vix_scan();          /* the password check's verdict for Vix's mood */
    ui_go_clean(UI_IDLE);
  } else {
    ui_go_clean(home());
  }
}

/* Lock when the USB host goes away (unplugged, unconfigured or suspended for USB_LOST_LOCK_MS),
 * through the same path as the manual lock (ui_lock: vault key, link session, pending request,
 * drive). Armed only after USB was configured while the vault was unlocked, so a device unlocked on
 * a power bank (no host) still works on its own. */
static void usb_loss_check(uint32_t now)
{
  static bool armed, lost;
  static uint32_t lost_ms;
  if (vault_state() != VAULT_UNLOCKED) {
    armed = false;
    lost = false;
    return;
  }
  if (usb_is_configured()) {
    armed = true;
    lost = false;
    return;
  }
  if (!armed || !u.set.usb_lock) return;
  if (!lost) {
    lost = true;      /* a flag, not lost_ms == 0: "now | 1" could lie 1 ms in the future and */
    lost_ms = now;    /* make now - lost_ms wrap to 4294967295 within the same millisecond */
  } else if ((now - lost_ms) > USB_LOST_LOCK_MS) {
    console_printf("[ui] USB host gone for %lu ms: lock\n", (unsigned long)(now - lost_ms));
    armed = false;
    lost = false;
    ui_lock();
  }
}

void ui_set_usb_lock(bool on) { u.set.usb_lock = on; ui_settings_mark(); (void)ui_settings_commit(true); }
bool ui_usb_lock(void) { return u.set.usb_lock; }
void ui_set_host_info(bool on) { u.set.host_info = on; ui_settings_mark(); (void)ui_settings_commit(true); }
bool ui_host_info(void) { return u.set.host_info; }
void ui_set_host_text(bool on) { u.set.host_text = on; ui_settings_mark(); (void)ui_settings_commit(true); }
bool ui_host_text(void) { return u.set.host_text; }
bool ui_set_clean_time(uint16_t minutes)
{
  for (uint8_t k = 0; k < SETTINGS_CLEAN_COUNT; k++) {
    if (settings_clean_min[k] == minutes) {
      u.set.clean = k;
      ui_settings_mark();
      (void)ui_settings_commit(true);
      return true;
    }
  }
  return false;
}
uint16_t ui_clean_time(void) { return settings_clean_min[u.set.clean < SETTINGS_CLEAN_COUNT ? u.set.clean : 0u]; }
void ui_set_sort_az(bool on) { u.set.sort_az = on; ui_settings_mark(); (void)ui_settings_commit(true); ui_redraw(); }
bool ui_sort_az(void) { return u.set.sort_az; }
void ui_set_dark(bool on) { u.set.dark = on; ui_settings_mark(); (void)ui_settings_commit(true); }
bool ui_dark(void) { return u.set.dark; }

void ui_idle_now(void) { u.idle_now = true; }
uint16_t ui_idle_timeout(void) { return settings_idle_s[u.set.idle]; }
void ui_set_idle(uint16_t seconds)
{
  uint8_t i = 0;
  for (uint8_t k = 0; k < SETTINGS_IDLE_COUNT; k++) {
    if (settings_idle_s[k] <= seconds) i = k;
  }
  u.set.idle = i;
  ui_settings_mark();
  (void)ui_settings_commit(true);
}

static uint32_t standby_wake_s;   /* != 0: the RTC wakes the device this long after Standby begins */

void ui_sleep_now_wake(uint32_t seconds)
{
  standby_wake_s = seconds;
  ui_sleep_now();
}

static void enter_standby(void)
{
  if (standby_wake_s != 0u) (void)rtc_clock_wakeup_after(standby_wake_s);
  console_printf("[power] standby (sleep screen refreshed in %lu ms), BTN4 wakes\n",
                 (unsigned long)epd_last_refresh_ms());
  usb_stop();                               /* clean detach from the host */
  (void)display_sleep();                    /* panel keeps the image without power */
  leds_set(LED_RED, LED_OFF);
  leds_set(LED_BLUE, LED_OFF);
  leds_poll();
  console_flush();
  HAL_Delay(30);                            /* USB detach seen by the host */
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
  if (u.screen == UI_UPDATE && !u.update_hold && !display_busy() && (now - u.entered_ms) > 500u) {
    bool possible = boot_dfu_possible();
    boot_enter_dfu();                        /* returns when the build does not allow it or no hold was seen */
    console_puts("[ui] firmware update: USB DFU entry not possible\n");
    if (possible) ui_message("update", "not started:", "hold UPDATE (B4)", "in the settings", home(), 4000u);
    else ui_message("update", "USB update mode", "is not possible", "in this build", home(), 4000u);
  }

  if (u.screen == UI_BOOT && (now - u.entered_ms) > BOOT_SHOW_MS && !display_busy()) {
    ui_go(home(), true);     /* FULL: a PARTIAL left a ghost of the boot log behind */
  }
  if (u.screen == UI_MESSAGE && u.msg_ms != 0u && (now - u.entered_ms) > u.msg_ms) {
    ui_go(u.msg_next, false);
  }
  if (u.screen == UI_LOCK || u.screen == UI_IDLE) {
    bool valid;
    uint32_t t = ui_now_unix(&valid);
    bool minute = valid && (uint32_t)((int32_t)t + (int32_t)u.set.tz_min * 60) / 60u != u.drawn_minute;
    if ((minute || usb_is_configured() != u.drawn_usb) && !display_busy()) {
      ui_redraw();
    }
  }
  usb_loss_check(now);
  if (may_idle(now)) go_idle();
  host_idle_tick(now);
  ui_host_page_tick(now);
  ui_drive_tick();
  ui_peek_tick(now);
  ui_vix_tick(now);
  ui_focus_tick();
  ui_qr_tick();
#if INKVAULT_GAMES
  games_tick();
#endif
  static bool was_unlocked;
  static uint8_t fewest = VAULT_MAX_ATTEMPTS;              /* attempts left, lowest seen while locked */
  bool unlocked = (vault_state() == VAULT_UNLOCKED);
  if (vault_state() == VAULT_LOCKED && vault_attempts_left() < fewest) fewest = vault_attempts_left();
  if (unlocked && !was_unlocked) {
    u.last_input_ms = now;                                 /* the auto-lock time counts from the unlock */
    static bool tamper_told;                               /* once per start: the record stays until 'tamp clear' */
    bool tamper = !tamper_told && tamp_last() != NULL;
    ui_vix_unlocked((uint8_t)(VAULT_MAX_ATTEMPTS - fewest), tamper);   /* wrong PINs since the last unlock, any way in */
    fewest = VAULT_MAX_ATTEMPTS;
    if (tamper) {
      tamper_told = true;
      ui_message_anim(IVG_ANIM_SCARED, "tamper", "tamper event", "before this start;", "the device reset", UI_LIST,
                      8000);
    }
  }
#if INKVAULT_SECURE_LINK
  static uint32_t strangers_seen;
  uint32_t strangers = link_secure_strangers();
  if (strangers != strangers_seen) {
    strangers_seen = strangers;
    if (unlocked) ui_vix_stranger();
  }
#endif
  if (!unlocked && was_unlocked) {
    ui_host_page_clear();                                  /* the computer's words do not outlive the session */
    ui_vix_forget();
  }
  was_unlocked = unlocked;
  uint32_t autolock_s = settings_autolock_s[u.set.autolock];
  if (unlocked && autolock_s != 0u &&
      (now - u.last_input_ms) > autolock_s * 1000u && !usb_kbd_busy()) {
    ui_lock();
  }
  ui_vault_tick(u.screen);
  ui_link_tick();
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
  display_set_ready(ui_render_ready);
  display_set_screen_namer(ui_screen_name);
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
  uint16_t ext = vault_settings_ext();
  settings_unpack_ext((uint8_t)ext, &u.set);
  settings_unpack_ext2((uint8_t)(ext >> 8), &u.set);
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
  uint16_t ext = (uint16_t)(settings_pack_ext(&u.set) | (uint16_t)settings_pack_ext2(&u.set) << 8);
  vault_result_t r = vault_save_settings2(settings_pack(&u.set), ext);
  if (r == VAULT_ERR_HOLD) {
    /* A weaker auto-lock or usb lock without the owner's hold (the settings screen asks for it first):
     * keep the stored ones, in effect and in the vault, and store the rest. */
    settings_t old;
    (void)settings_unpack(vault_settings(), &old);
    settings_unpack_ext((uint8_t)vault_settings_ext(), &old);
    settings_unpack_ext2((uint8_t)(vault_settings_ext() >> 8), &old);
    u.set.autolock = old.autolock;
    u.set.usb_lock = old.usb_lock;
    u.set.host_text = old.host_text;
    console_puts("[ui] weaker auto-lock / usb lock / computer text not stored: no B4 hold\n");
    ext = (uint16_t)(settings_pack_ext(&u.set) | (uint16_t)settings_pack_ext2(&u.set) << 8);
    r = vault_save_settings2(settings_pack(&u.set), ext);
  }
  if (r != VAULT_OK) return false;
  u.set_dirty = false;
  return true;
}

bool ui_settings_weaker(uint32_t *arg)
{
  if (!u.set_dirty || vault_state() == VAULT_NONE) return false;
  uint16_t ext = (uint16_t)(settings_pack_ext(&u.set) | (uint16_t)settings_pack_ext2(&u.set) << 8);
  uint32_t w = settings_pack(&u.set);
  if (!settings_weaker(vault_settings(), vault_settings_ext(), w, ext)) return false;
  *arg = settings_guard_arg(w, ext);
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
bool ui_set_full_refresh(uint8_t mode)
{
  if (mode >= SETTINGS_FULL_COUNT) return false;
  u.set.full_refresh = mode;
  ui_settings_mark();
  (void)ui_settings_commit(true);
  return true;
}
uint8_t ui_full_refresh(void) { return u.set.full_refresh; }
bool ui_leds(void) { return u.set.leds; }
const char *ui_screen_name(void) { return screen_names[u.screen]; }
bool ui_show_qr(uint16_t id)
{
  if (vault_state() != VAULT_UNLOCKED) return false;
  return ui_vault_qr(id);
}

bool ui_open_drive(void)
{
  if (vault_state() != VAULT_UNLOCKED) return false;
  ui_drive_open(UI_LIST);
  return true;
}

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
