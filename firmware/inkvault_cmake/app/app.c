/* InkVault firmware: initialisation, main loop and the development console.
 *
 * - UART console on the ST-LINK VCP (115200 8N1), type 'help'.
 * - Four buttons with gestures (short, double, long, repeat, two-button
 *   chord): every gesture is logged on UART and shown on screen. Gestures can
 *   be emulated from the console: press, long, double, chord.
 * - Status LEDs: blue heartbeat, red flashes on gestures; console 'led'.
 * - RTC on LSE (UTC), console 'time'.
 * - USB composite device: HID keyboard ('type'), CDC "Companion" (binary
 *   link protocol, app/link/), MSC drive (RAM disk) and CDC "Console", which
 *   mirrors this console (development builds only).
 * - E-paper (portrait): soft-key labels in the four corners, red title.
 *   Button presses use a fast black/white PARTIAL refresh; a slow three-colour
 *   FULL refresh runs at boot, after many partials and after idle time.
 */
#include "app.h"

#if !INKVAULT_DEV_COMMANDS
#pragma GCC diagnostic ignored "-Wunused-function"
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "audit.h"
#include "build_info.h"
#include "autotype.h"
#include "backup.h"
#include "boot_dfu.h"
#include "buttons.h"
#include "console.h"
#include "crypto.h"
#include "display.h"
#include "epd_ssd1680.h"
#include "fault.h"
#include "leds.h"
#include "link.h"
#include "link_fill.h"
#include "link_pairs.h"
#include "link_secure.h"
#include "ecc_p256.h"
#include "main.h"
#include "mx_icache.h"
#include "nvm.h"
#include "ramdisk.h"
#include "rtc_clock.h"
#include "base32.h"
#include "entries.h"
#include "otp.h"
#include "otp_entry.h"
#include "power.h"
#include "pwgen.h"
#include "wordlist.h"
#if INKVAULT_GAMES
#include "tetris.h"
#endif
#include "usb.h"
#include "settings.h"
#include "ui.h"
#include "vault.h"
#include "version.h"
#include "vlog.h"


static struct {
  uint32_t presses[BUTTON_COUNT];
  bool raw_log;                 /* log DOWN/UP events */
  uint32_t loop_max_cycles;     /* longest main-loop iteration since last 'info' */
  bool loop_reset;              /* clear loop_max_cycles after this iteration */
  bool crypto_ok;               /* boot self-test result */
} st;

/* ------------------------------------------------------------------ */
/* Console commands                                                    */

static void cmd_help(int argc, char **argv)
{
  (void)argc; (void)argv;
  console_print_help();
}

static void cmd_info(int argc, char **argv)
{
  (void)argc; (void)argv;
  const uint32_t *uid = (const uint32_t *)UID_BASE;
  console_printf("%s v%s, commit %s, built %s\n", FW_NAME, FW_VERSION, INKVAULT_GIT, INKVAULT_BUILD_TIME);
  console_printf("UID      %08lX-%08lX-%08lX\n", (unsigned long)uid[2], (unsigned long)uid[1],
                 (unsigned long)uid[0]);
  console_printf("SYSCLK   %lu Hz\n", (unsigned long)HAL_RCC_GetSYSCLKFreq());
  console_printf("uptime   %lu ms\n", (unsigned long)HAL_GetTick());
  display_print_info();
  console_printf("stack    %lu of %lu bytes used (high-water mark)\n", (unsigned long)fault_stack_used(),
                 (unsigned long)fault_stack_size());
  if (fault_last() != NULL) {
    console_puts("fault    last reset: ");
    fault_print(fault_last());
  }
  console_printf("loop     max %lu us since last 'info' (blocking check)\n",
                 (unsigned long)(st.loop_max_cycles / (HAL_RCC_GetSYSCLKFreq() / 1000000u)));
  st.loop_reset = true;   /* after this iteration, so 'info' itself is not counted */
}

static void cmd_btn(int argc, char **argv)
{
  buttons_timing_t t;
  buttons_get_timing(&t);

  if (argc >= 5 && strcmp(argv[1], "timing") == 0) {
    t.long_ms = (uint16_t)atoi(argv[2]);
    t.double_ms = (uint16_t)atoi(argv[3]);
    t.repeat_ms = (uint16_t)atoi(argv[4]);
    if (t.long_ms < 200u || t.double_ms < 100u) {
      console_puts("long >= 200 ms, double >= 100 ms\n");
      return;
    }
    buttons_set_timing(&t);
  } else if (argc >= 3 && strcmp(argv[1], "double") == 0) {
    buttons_set_double_mask((uint8_t)strtoul(argv[2], NULL, 0));
  } else if (argc >= 3 && strcmp(argv[1], "raw") == 0) {
    st.raw_log = (strcmp(argv[2], "on") == 0);
  } else if (argc > 1) {
    console_puts("usage: btn | btn timing <long> <double> <repeat> | btn double <mask> | btn raw on|off\n");
    return;
  }
  for (uint8_t b = 1; b <= BUTTON_COUNT; b++) {
    console_printf("BTN%u  raw=%s  state=%s  presses=%lu\n", b, buttons_raw_pressed(b) ? "DOWN" : "up",
                   buttons_is_pressed(b) ? "DOWN" : "up", (unsigned long)st.presses[b - 1u]);
  }
  console_printf("timing: long %u ms, double %u ms, repeat %u ms; double mask 0x%X; raw log %s; dropped %lu\n",
                 t.long_ms, t.double_ms, t.repeat_ms, buttons_get_double_mask(), st.raw_log ? "on" : "off",
                 (unsigned long)buttons_dropped_events());
}

static int arg_button(int argc, char **argv, int idx)
{
  int b = (argc > idx) ? atoi(argv[idx]) : 0;
  return (b >= 1 && b <= (int)BUTTON_COUNT) ? b : 0;
}

static void emu_result(bool ok)
{
  if (!ok) {
    console_puts("emulation queue full, wait\n");
  }
}

static void cmd_press(int argc, char **argv)
{
  int b = arg_button(argc, argv, 1);
  if (!b) {
    console_puts("usage: press <1-4>\n");
    return;
  }
  emu_result(buttons_emulate_click((uint8_t)b));
}

static void cmd_long(int argc, char **argv)
{
  int b = arg_button(argc, argv, 1);
  if (!b) {
    console_puts("usage: long <1-4> [hold ms]\n");
    return;
  }
  uint16_t hold = (argc > 2) ? (uint16_t)atoi(argv[2]) : 0u;
  emu_result(buttons_emulate_long((uint8_t)b, hold));
}

static void cmd_double(int argc, char **argv)
{
  int b = arg_button(argc, argv, 1);
  if (!b) {
    console_puts("usage: double <1-4>\n");
    return;
  }
  emu_result(buttons_emulate_double((uint8_t)b));
}

static void cmd_chord(int argc, char **argv)
{
  int a = arg_button(argc, argv, 1);
  int b = arg_button(argc, argv, 2);
  if (!a || !b || a == b) {
    console_puts("usage: chord <1-4> <1-4> [hold ms]\n");
    return;
  }
  uint16_t hold = (argc > 3) ? (uint16_t)atoi(argv[3]) : 0u;
  emu_result(buttons_emulate_chord((uint8_t)a, (uint8_t)b, hold));
}

static void cmd_led(int argc, char **argv)
{
  if (argc >= 3) {
    int first = 0, last = (int)LED_COUNT - 1;
    if (strcmp(argv[1], "red") == 0) {
      last = 0;
    } else if (strcmp(argv[1], "blue") == 0) {
      first = 1;
    } else if (strcmp(argv[1], "all") != 0) {
      first = 1; last = 0;   /* invalid */
    }
    bool flash = (strcmp(argv[2], "flash") == 0);
    led_mode_t m = flash ? LED_OFF : leds_mode_from_name(argv[2]);
    if (first > last || m == LED_MODE_COUNT) {
      console_puts("usage: led [red|blue|all off|on|slow|fast|beat|pulse|flash [n]]\n");
      return;
    }
    for (int i = first; i <= last; i++) {
      if (flash) {
        leds_flash((led_id_t)i, (uint8_t)((argc > 3) ? atoi(argv[3]) : 1));
      } else {
        leds_set((led_id_t)i, m);
      }
    }
  } else if (argc == 2) {
    console_puts("usage: led [red|blue|all off|on|slow|fast|beat|pulse|flash [n]]\n");
    return;
  }
  console_printf("red %s, blue %s\n", leds_mode_name(leds_get(LED_RED)), leds_mode_name(leds_get(LED_BLUE)));
}

static void print_time(void)
{
  rtc_datetime_t dt;
  uint32_t unix_s;
  uint16_t ms;
  if (!rtc_clock_get_unix(&unix_s, &ms)) {
    console_puts("time not set; usage: time set <unix> | time set YYYY-MM-DD HH:MM:SS\n");
    return;
  }
  rtc_unix_to_datetime(unix_s, &dt);
  console_printf("%04u-%02u-%02u %02u:%02u:%02u.%03u UTC  unix %lu\n", dt.year, dt.month, dt.day, dt.hour,
                 dt.min, dt.sec, ms, (unsigned long)unix_s);
}

/* Parse "a<sep>b<sep>c" of decimal numbers (no sscanf: keeps flash small). */
static bool parse_fields(const char *p, char sep, uint32_t out[3])
{
  for (int k = 0; k < 3; k++) {
    char *end;
    if (*p < '0' || *p > '9') {
      return false;
    }
    out[k] = (uint32_t)strtoul(p, &end, 10);
    if (*end != (k < 2 ? sep : '\0')) {
      return false;
    }
    p = end + 1;
  }
  return true;
}

static void cmd_time(int argc, char **argv)
{
#if !INKVAULT_DEV_COMMANDS
  if (argc > 1) {                     /* demo build: read-only; set the clock with the companion (time sync) */
    console_puts("time: read-only in the demo build (use: inkvault_link.py time sync)\n");
    argc = 1;
  }
#endif
  if (argc >= 3 && strcmp(argv[1], "set") == 0) {
    uint32_t unix_s;
    if (argc >= 4) {
      uint32_t dv[3], tv[3];
      if (!parse_fields(argv[2], '-', dv) || !parse_fields(argv[3], ':', tv)) {
        console_puts("bad date/time\n");
        return;
      }
      uint32_t y = dv[0], mo = dv[1], d = dv[2], h = tv[0], mi = tv[1], se = tv[2];
      if (mo < 1u || mo > 12u || d < 1u || d > 31u || h > 23u || mi > 59u || se > 59u) {
        console_puts("bad date/time\n");
        return;
      }
      rtc_datetime_t dt = { (uint16_t)y, (uint8_t)mo, (uint8_t)d, (uint8_t)h, (uint8_t)mi, (uint8_t)se };
      unix_s = rtc_datetime_to_unix(&dt);
    } else {
      unix_s = (uint32_t)strtoul(argv[2], NULL, 10);
    }
    if (!rtc_clock_set_unix(unix_s)) {
      console_puts("time set failed (range 2000..2099)\n");
      return;
    }
  } else if (argc > 1) {
    console_puts("usage: time | time set <unix> | time set YYYY-MM-DD HH:MM:SS\n");
    return;
  }
  print_time();
}

static void cmd_dfu(int argc, char **argv)
{
  boot_info_t b;
  boot_get_info(&b);
  console_printf("boot     BOOT_SEL %s, BOOT0 bit %u, RDP code 0x%02X, EMPTY %u -> USB DFU entry %s\n",
                 b.boot_sel_pin ? "pin" : "option bit", b.boot0_bit, b.rdp_level, b.empty,
                 boot_dfu_possible() ? "possible" : "NOT possible with these option bytes");
  if (argc > 1 && strcmp(argv[1], "enter") == 0) {
#if INKVAULT_DFU_ENTRY
    console_puts("entering the ROM USB DFU bootloader (0483:df11); power cycle or 'go' to leave\n");
    HAL_Delay(20);
    boot_enter_dfu();
    console_puts("DFU entry not possible\n");
#else
    console_puts("DFU entry not compiled in (INKVAULT_DFU_ENTRY = 0)\n");
#endif
  }
}

/* RAM-only AES-GCM stress: random key/nonce/length/data, encrypt + decrypt. */
static void gcm_stress(uint32_t n)
{
  static uint8_t pt[2048], ct[2048], back[2048];
  uint8_t key[32], nonce[12], aad[16], tag[16];
  uint32_t enc_fail = 0, dec_fail = 0, mism = 0, t0 = HAL_GetTick();
  for (uint32_t i = 0; i < n; i++) {
    uint16_t len;
    (void)crypto_random(&len, 2);
    len = (uint16_t)(len % sizeof(pt));
    (void)crypto_random(key, 32);
    (void)crypto_random(nonce, 12);
    (void)crypto_random(aad, 16);
    (void)crypto_random(pt, len);
    if (!crypto_gcm_encrypt(key, nonce, aad, 16, pt, ct, len, tag)) { enc_fail++; continue; }
    if (!crypto_gcm_decrypt(key, nonce, aad, 16, ct, back, len, tag)) {
      if (dec_fail++ < 5u) console_printf("  decrypt fail #%lu len %u (len%%16=%u)\n", (unsigned long)i, len, len % 16u);
      continue;
    }
    if (memcmp(pt, back, len) != 0) mism++;
  }
  console_printf("gcm stress: %lu runs, encrypt fail %lu, decrypt fail %lu, mismatch %lu, %lu ms\n",
                 (unsigned long)n, (unsigned long)enc_fail, (unsigned long)dec_fail, (unsigned long)mism,
                 (unsigned long)(HAL_GetTick() - t0));
}

static void cmd_icache(int argc, char **argv)
{
  hal_icache_handle_t *h = mx_icache_gethandle();
  if (argc > 1 && strcmp(argv[1], "off") == 0) {
    console_printf("icache stop: %s\n", HAL_ICACHE_Stop(h) == HAL_OK ? "ok" : "error");
  } else if (argc > 1 && strcmp(argv[1], "on") == 0) {
    console_printf("icache start: %s\n", HAL_ICACHE_Start(h, HAL_ICACHE_IT_NONE) == HAL_OK ? "ok" : "error");
  }
  console_printf("icache CR 0x%08lX SR 0x%08lX\n", (unsigned long)ICACHE->CR, (unsigned long)ICACHE->SR);
}

static void cmd_selftest(int argc, char **argv)
{
  if (argc > 2 && strcmp(argv[1], "gcm") == 0) {
    gcm_stress((uint32_t)atoi(argv[2]));
    return;
  }
  uint32_t t0 = HAL_GetTick();
  crypto_selftest(true);
  (void)otp_selftest(true);
  console_printf("(%lu ms)\n", (unsigned long)(HAL_GetTick() - t0));
}

static void cmd_rng(int argc, char **argv)
{
  uint8_t b[32];
  int n = (argc > 1) ? atoi(argv[1]) : 16;
  if (n < 1 || n > 32) n = 16;
  if (!crypto_random(b, (size_t)n)) {
    console_puts("rng error\n");
    return;
  }
  for (int i = 0; i < n; i++) console_printf("%02x", b[i]);
  console_puts("\n");
}

static uint32_t xorshift(uint32_t *s)
{
  uint32_t x = *s;
  x ^= x << 13; x ^= x >> 17; x ^= x << 5;
  return *s = x;
}

/* nvm test [page]: erase, fill with a pseudo-random pattern, read back,
 * check write-once and alignment rules, erase again. Bank 2 only. */
static void nvm_selftest(uint32_t page, bool keep)
{
  static uint8_t buf[256];
  uint32_t base = page * NVM_PAGE_SIZE, seed, t0, t_erase, t_prog = 0;
  nvm_status_t r;

  t0 = HAL_GetTick();
  r = nvm_erase_page(page);
  t_erase = HAL_GetTick() - t0;
  console_printf("erase page %lu: %s (%lu ms)\n", (unsigned long)page, nvm_status_name(r), (unsigned long)t_erase);
  if (r != NVM_OK) return;

  seed = 0x1234567u + page;
  for (uint32_t off = 0; off < NVM_PAGE_SIZE && r == NVM_OK; off += sizeof(buf)) {
    for (size_t i = 0; i < sizeof(buf); i += 4) {
      uint32_t v = xorshift(&seed);
      memcpy(&buf[i], &v, 4);
    }
    t0 = HAL_GetTick();
    r = nvm_program(base + off, buf, sizeof(buf));
    t_prog += HAL_GetTick() - t0;
  }
  console_printf("program 8 KB: %s (%lu ms)\n", nvm_status_name(r), (unsigned long)t_prog);
  if (r != NVM_OK) return;

  seed = 0x1234567u + page;
  bool same = true;
  for (uint32_t off = 0; off < NVM_PAGE_SIZE && same; off += sizeof(buf)) {
    uint8_t want[4];
    if (nvm_read(base + off, buf, sizeof(buf)) != NVM_OK) { same = false; break; }
    for (size_t i = 0; i < sizeof(buf); i += 4) {
      uint32_t v = xorshift(&seed);
      memcpy(want, &v, 4);
      if (memcmp(&buf[i], want, 4) != 0) { same = false; break; }
    }
  }
  console_printf("read back: %s\n", same ? "ok" : "MISMATCH");

  memset(buf, 0, 16);
  r = nvm_program(base, buf, 16);
  console_printf("write-once rule: %s\n", r == NVM_ERR_NOT_ERASED ? "ok (refused)" : nvm_status_name(r));
  r = nvm_program(base + 8u, buf, 16);
  console_printf("alignment rule: %s\n", r == NVM_ERR_RANGE ? "ok (refused)" : nvm_status_name(r));
  r = nvm_program(NVM_SIZE, buf, 16);
  console_printf("bank-2 bound: %s\n", r == NVM_ERR_RANGE ? "ok (refused)" : nvm_status_name(r));

  if (keep) {
    console_puts("pattern kept (for the survive-reflash check)\n");
    return;
  }
  r = nvm_erase_page(page);
  console_printf("erase again: %s\n", nvm_status_name(r));
}

static void cmd_nvm(int argc, char **argv)
{
  if (argc > 1 && strcmp(argv[1], "test") == 0) {
    uint32_t page = (argc > 2) ? (uint32_t)atoi(argv[2]) : 63u;
    if (page < 56u || page >= NVM_PAGES) {
      console_puts("test pages: 56..63 (spare area of bank 2)\n");
      return;
    }
    nvm_selftest(page, argc > 3 && strcmp(argv[3], "keep") == 0);
  } else if (argc > 2 && strcmp(argv[1], "dump") == 0) {
    uint32_t off = (uint32_t)strtoul(argv[2], NULL, 0);
    uint32_t len = (argc > 3) ? (uint32_t)strtoul(argv[3], NULL, 0) : 32u;
    uint8_t b[64];
    if (len > sizeof(b)) len = sizeof(b);
    nvm_status_t r = nvm_read(off, b, len);
    console_printf("0x%08lX:", (unsigned long)(NVM_BASE + off));
    for (uint32_t i = 0; r == NVM_OK && i < len; i++) console_printf(" %02x", b[i]);
    console_printf("  (%s)\n", nvm_status_name(r));
  } else if (argc > 1) {
    console_puts("usage: nvm [test [56-63] [keep] | dump <offset> [len]]\n");
    return;
  }
  nvm_stats_t n;
  nvm_get_stats(&n);
  console_printf("nvm      bank 2 at 0x%08lX, %u pages x %u B; erases %lu, units written %lu, ECC corrected %lu, ECC errors %lu\n",
                 (unsigned long)NVM_BASE, (unsigned)NVM_PAGES, (unsigned)NVM_PAGE_SIZE, (unsigned long)n.erases,
                 (unsigned long)n.units_written, (unsigned long)n.ecc_corrected, (unsigned long)n.ecc_errors);
}

/* Development console for the vault; the real UI enters the PIN with the
 * Grid PIN screen. The console line is wiped after each command. */
static void cmd_vault(int argc, char **argv)
{
  const char *sub = (argc > 1) ? argv[1] : "";
  vault_result_t r = VAULT_OK;
  uint32_t t0 = HAL_GetTick();
  bool did = true;

  if (strcmp(sub, "create") == 0 && argc > 2) {
    r = vault_create(argv[2]);
  } else if (strcmp(sub, "unlock") == 0 && argc > 2) {
    r = vault_unlock(argv[2]);
  } else if (strcmp(sub, "lock") == 0) {
    vault_lock();
  } else if (strcmp(sub, "pin") == 0 && argc > 2) {
    r = vault_change_pin(argv[2]);
  } else if (strcmp(sub, "wipe") == 0 && argc > 2 && strcmp(argv[2], "yes") == 0) {
    r = vault_wipe();
  } else if (argc > 1) {
    console_puts("usage: vault [create <PIN> | unlock <PIN> | lock | pin <NEW> | wipe yes]  (PIN = 6 hex)\n");
    return;
  } else {
    did = false;
  }
  if (did) {
    console_printf("vault %s: %s (%lu ms)\n", sub, vault_result_name(r), (unsigned long)(HAL_GetTick() - t0));
  }
  console_printf("vault    %s, attempts left %u, state record seq %lu\n", vault_state_name(vault_state()),
                 vault_attempts_left(), (unsigned long)vault_state_seq());
  const uint8_t *k = vault_key();
  if (k != NULL) {
    /* Key identifier for tests: 4 bytes of SHA-256(key || "id"), not the key. */
    uint8_t buf[VAULT_KEY_LEN + 2], h[32];
    memcpy(buf, k, VAULT_KEY_LEN);
    buf[VAULT_KEY_LEN] = 'i';
    buf[VAULT_KEY_LEN + 1] = 'd';
    if (crypto_sha256(buf, sizeof(buf), h)) {
      console_printf("key id   %02x%02x%02x%02x\n", h[0], h[1], h[2], h[3]);
    }
    crypto_wipe(buf, sizeof(buf));
  }
}

static void print_vlog_stats(void)
{
  vlog_stats_t v;
  vlog_get_stats(&v);
  console_printf("log      %lu records (entries + audit), %lu tombstones; live %lu B, stale %lu B, free %lu B, erased pages %lu, GC %lu, seq %lu, bad %lu\n",
                 (unsigned long)v.records, (unsigned long)v.tombstones, (unsigned long)v.live_bytes,
                 (unsigned long)v.stale_bytes, (unsigned long)v.free_bytes, (unsigned long)v.erased_pages,
                 (unsigned long)v.gc_runs, (unsigned long)v.seq, (unsigned long)v.bad_records);
  console_printf("restore  last commit seq %lu%s\n", (unsigned long)v.txn_seq,
                 vlog_txn_active() ? ", a restore is being written" : "");
}

/* entry txntest stage|commit: a restore-style transaction that stages a copy
 * of every entry under its own id (same content). "stage" also stages a copy
 * of the first entry under a free id and leaves the transaction open: reset
 * the board now, the vault must come back unchanged. "commit" switches to the
 * copies: same entries, same content, new records. Nothing is printed but
 * counts. Commits only if every entry was staged. */
static void entry_txn_test(bool commit)
{
  static uint8_t b[VLOG_MAX_DATA];
  uint16_t n = 0, first = vlog_next(0);
  vlog_result_t r = vlog_txn_begin();
  for (uint16_t id = first; id != 0u && r == VLOG_OK; id = vlog_next(id)) {
    uint8_t type = 0;
    uint16_t len = 0;
    r = vlog_get(id, &type, b, sizeof(b), &len);
    if (r == VLOG_OK) r = vlog_txn_put(id, type, b, len);
    if (r == VLOG_OK) n++;
  }
  uint16_t extra = 0;
  if (r == VLOG_OK && !commit && first != 0u) {
    uint8_t type = 0;
    uint16_t len = 0;
    extra = vlog_new_id();
    r = vlog_get(first, &type, b, sizeof(b), &len);
    if (r == VLOG_OK) r = (extra != 0u) ? vlog_txn_put(extra, type, b, len) : VLOG_ERR_IDS;
  }
  crypto_wipe(b, sizeof(b));
  if (r != VLOG_OK) {
    vlog_txn_abort();
    console_printf("txntest: %s after %u entries, aborted (vault unchanged)\n", vlog_result_name(r), n);
    return;
  }
  if (!commit) {
    console_printf("txntest: staged %u entries + a copy of #%u as #%u, transaction open: reset the board now\n",
                   n, first, extra);
    return;
  }
  r = vlog_txn_commit();
  console_printf("txntest: staged %u entries, commit %s\n", n, vlog_result_name(r));
  ui_refresh_entries();
}

/* entry stress <n>: n updates of 3 note entries with random sizes and
 * contents, each read back and compared; forces garbage collection. */
static void entry_stress(uint32_t n)
{
  static uint8_t data[2048], back[2048];
  uint16_t ids[3] = { 0, 0, 0 };
  uint32_t errors = 0, t0 = HAL_GetTick();
  for (uint32_t i = 0; i < n && errors < 5u; i++) {
    uint16_t len = 0;
    uint8_t r8 = 0;
    (void)crypto_random(&len, sizeof(len));
    (void)crypto_random(&r8, 1);
    len = (uint16_t)(16u + len % (sizeof(data) - 16u));
    (void)crypto_random(data, len);
    uint32_t k = r8 % 3u;
    entry_field_desc_t f = { FIELD_NOTES, len, data };
    vlog_result_t r = entry_write(&ids[k], ENTRY_NOTE, &f, 1);
    uint16_t got = 0;
    if (r == VLOG_OK) r = entry_field(ids[k], FIELD_NOTES, back, sizeof(back), &got);
    if (r != VLOG_OK || got != len || memcmp(data, back, len) != 0) {
      errors++;
      vlog_debug_dump(ids[k], console_printf);
      uint32_t cerr = crypto_last_error();
      uint32_t off = vlog_debug_offset(ids[k]);
      vlog_stats_t vs;
      vlog_get_stats(&vs);
      uint16_t got2 = 0;
      vlog_result_t r2 = entry_field(ids[k], FIELD_NOTES, back, sizeof(back), &got2);
      bool same2 = (r2 == VLOG_OK && got2 == len && memcmp(data, back, len) == 0);
      console_printf("stress %lu: %s [crypto step %lu status %lu] (len %u) at 0x%05lX page %lu+0x%04lX, gc %lu; retry: %s%s\n",
                     (unsigned long)i, vlog_result_name(r), (unsigned long)(cerr >> 8), (unsigned long)(cerr & 0xFFu),
                     len, (unsigned long)off,
                     (unsigned long)(off / NVM_PAGE_SIZE), (unsigned long)(off % NVM_PAGE_SIZE),
                     (unsigned long)vs.gc_runs, vlog_result_name(r2), same2 ? " (data ok)" : "");
    }
  }
  crypto_rng_stats_t rs;
  crypto_rng_get_stats(&rs);
  console_printf("stress: %lu updates, %lu errors, %lu ms; ids %u %u %u; RNG errors %lu, recovered %lu, gave up %lu (last status 0x%08lX SR 0x%02lX)\n",
                 (unsigned long)n, (unsigned long)errors, (unsigned long)(HAL_GetTick() - t0), ids[0], ids[1], ids[2],
                 (unsigned long)rs.errors, (unsigned long)rs.recoveries, (unsigned long)rs.failures,
                 (unsigned long)rs.last_status, (unsigned long)rs.last_sr);
  crypto_wipe(data, sizeof(data));
  crypto_wipe(back, sizeof(back));
}

/* Development console for entries. Fields cannot contain spaces here. */
/* audit [n]: the newest n records of the fill log; domains, titles and results, never a secret. */
static void cmd_audit(int argc, char **argv)
{
  uint32_t last = audit_last();
  if (vault_key() == NULL) {
    console_puts("audit: vault locked\n");
    return;
  }
  uint32_t n = argc > 1 ? (uint32_t)atoi(argv[1]) : 10u;
  console_printf("audit: newest %lu\n", (unsigned long)last);
  for (uint32_t no = last; no > 0u && last - no < n && last - no < AUDIT_SLOTS; no--) {
    audit_rec_t r;
    if (!audit_get(no, &r)) continue;
    char types[3 * AUDIT_TYPES_MAX + 1u];
    size_t tl = 0;
    types[0] = '\0';
    for (uint8_t i = 0; i < r.n && tl + 4u < sizeof(types); i++) {
      tl += (size_t)snprintf(&types[tl], sizeof(types) - tl, "%s%u", i ? "," : "", r.types[i]);
    }
    console_printf("#%lu t=%lu%s %s reason=%u kind=%u step=%u types=[%s] done=0x%x site=%s title=%s note=%s\n",
                   (unsigned long)r.no, (unsigned long)r.time, r.time_valid ? "" : "?", audit_result_name(r.result),
                   r.reason, r.kind, r.step, types, r.done, r.domain, r.title, r.note);
  }
}

static void cmd_entry(int argc, char **argv)
{
  const char *sub = (argc > 1) ? argv[1] : "list";
  static char a[ENTRY_FIELD_MAX + 1], b[ENTRY_FIELD_MAX + 1];
  uint16_t la = 0, lb = 0;
  vlog_result_t r = VLOG_OK;

  if (strcmp(sub, "list") == 0) {
    for (uint16_t id = vlog_next(0); id != 0u; id = vlog_next(id)) {
      uint8_t type;
      uint16_t len;
      (void)vlog_exists(id, &type, &len);
      r = entry_field(id, FIELD_TITLE, a, ENTRY_FIELD_MAX, &la);
      a[la] = '\0';
      console_printf("  #%-3u %-8s %4u B  %s\n", id, entry_type_name(type), len,
                     r == VLOG_OK ? a : vlog_result_name(r));
    }
  } else if (strcmp(sub, "add") == 0 && argc >= 5) {
    entry_field_desc_t f[4] = {
      { FIELD_TITLE, (uint16_t)strlen(argv[2]), argv[2] },
      { FIELD_USER, (uint16_t)strlen(argv[3]), argv[3] },
      { FIELD_PASSWORD, (uint16_t)strlen(argv[4]), argv[4] },
      { FIELD_URL, (uint16_t)(argc > 5 ? strlen(argv[5]) : 0u), argc > 5 ? argv[5] : "" },
    };
    uint16_t id = 0;
    r = entry_write(&id, ENTRY_PASSWORD, f, argc > 5 ? 4u : 3u);
    console_printf("entry add: %s, id %u\n", vlog_result_name(r), id);
  } else if (strcmp(sub, "show") == 0 && argc > 2) {
    uint16_t id = (uint16_t)atoi(argv[2]);
    uint8_t type = 0;
    if (!vlog_exists(id, &type, NULL)) {
      console_puts("no such entry\n");
      return;
    }
    static const struct { entry_field_t f; const char *name; } show[] = {
      { FIELD_TITLE, "title" }, { FIELD_USER, "user" }, { FIELD_URL, "url" },
    };
    console_printf("entry #%u (%s)\n", id, entry_type_name(type));
    for (size_t i = 0; i < sizeof(show) / sizeof(show[0]); i++) {
      r = entry_field(id, show[i].f, a, ENTRY_FIELD_MAX, &la);
      a[la] = '\0';
      if (r == VLOG_OK && la) console_printf("  %-9s %s\n", show[i].name, a);
    }
    r = entry_field(id, FIELD_PASSWORD, b, ENTRY_FIELD_MAX, &lb);
    if (r == VLOG_OK && lb) console_printf("  password  (%u characters, not shown)\n", lb);
    uint16_t lp = 0, lo = 0;      /* lengths only, never the values */
    if (entry_field(id, FIELD_PW_NEW, b, ENTRY_FIELD_MAX, &lp) == VLOG_OK && lp)
      console_printf("  new pw    pending, %u characters, not confirmed\n", lp);
    if (entry_field(id, FIELD_PW_OLD, b, ENTRY_FIELD_MAX, &lo) == VLOG_OK && lo)
      console_printf("  old pw    kept, %u characters\n", lo);
    crypto_wipe(b, sizeof(b));
    if (r != VLOG_OK) console_printf("  %s\n", vlog_result_name(r));
  } else if (strcmp(sub, "type") == 0 && argc > 2) {
    /* entry type <id> [login|user|pass|code|name|address|<n>]: the manual-typing actions;
     * <n> = action number from `entry actions <id>` */
    uint16_t id = (uint16_t)atoi(argv[2]);
    const char *what = (argc > 3) ? argv[3] : "pass";
    autotype_action_t acts[AUTOTYPE_MAX_ACTIONS], a = { 0, 0 };
    uint8_t na = autotype_actions(id, acts, AUTOTYPE_MAX_ACTIONS);
    static const struct { const char *w; uint8_t kind; } map[] = {
      { "login", AT_LOGIN }, { "user", AT_USER }, { "pass", AT_PASS }, { "code", AT_CODE },
      { "name", AT_FULL_NAME }, { "address", AT_ADDRESS },
    };
    bool found = false;
    if (what[0] >= '0' && what[0] <= '9') {
      unsigned k = (unsigned)atoi(what);
      if (k >= 1u && k <= na) { a = acts[k - 1u]; found = true; }
    } else {
      for (size_t i = 0; i < sizeof(map) / sizeof(map[0]) && !found; i++) {
        if (strcmp(what, map[i].w) == 0) { a.kind = map[i].kind; found = true; }
      }
    }
    static char out[AUTOTYPE_TEXT_MAX + 1u];
    size_t n = 0;
    uint32_t t = 0;
    uint16_t ms;
    bool valid = rtc_clock_get_unix(&t, &ms);
    if (!found || !autotype_text(id, &a, t, valid, out, sizeof(out), &n)) {
      console_printf("entry type: nothing to type (%s)\n", what);
    } else {
      size_t q = usb_kbd_type(out, n);
      console_printf("typing %s of entry #%u: %s\n", autotype_label(&a), id, q == n ? "queued" : "USB not ready / queue full");
    }
    crypto_wipe(out, sizeof(out));
  } else if (strcmp(sub, "actions") == 0 && argc > 2) {
    uint16_t id = (uint16_t)atoi(argv[2]);
    autotype_action_t acts[AUTOTYPE_MAX_ACTIONS];
    uint8_t na = autotype_actions(id, acts, AUTOTYPE_MAX_ACTIONS);
    for (uint8_t i = 0; i < na; i++) console_printf("  %u  %s\n", i + 1u, autotype_label(&acts[i]));
    console_printf("%u actions for entry #%u (manual typing; values never printed)\n", na, id);
  } else if (strcmp(sub, "exp") == 0 && argc > 3) {
    /* entry exp <id> <unix> | +<days> | +<h>h | -<days> | off  (relative to the device clock) */
    uint16_t id = (uint16_t)atoi(argv[2]);
    const char *a3 = argv[3];
    uint32_t now = 0;
    uint16_t ms;
    entry_field_desc_t fd = { FIELD_EXPIRES, 0, NULL };
    uint8_t b[4];
    if (strcmp(a3, "off") != 0) {
      int64_t t;
      if (a3[0] == '+' || a3[0] == '-') {
        if (!rtc_clock_get_unix(&now, &ms)) { console_puts("clock not set\n"); return; }
        long n = atol(a3);
        size_t L = strlen(a3);
        t = (int64_t)now + (int64_t)n * ((L > 1u && a3[L - 1u] == 'h') ? 3600 : 86400);
      } else {
        t = (int64_t)strtoul(a3, NULL, 10);
      }
      if (t < (int64_t)ENTRY_EXPIRES_MIN || t > (int64_t)ENTRY_EXPIRES_MAX) { console_puts("out of range 2000..2100\n"); return; }
      uint32_t u = (uint32_t)t;
      b[0] = (uint8_t)u; b[1] = (uint8_t)(u >> 8); b[2] = (uint8_t)(u >> 16); b[3] = (uint8_t)(u >> 24);
      fd.len = 4;
      fd.data = b;
    }
    r = entry_update(&id, 0, &fd, 1);
    console_printf("entry exp: %s\n", vlog_result_name(r));
    ui_refresh_entries();
  } else if (strcmp(sub, "del") == 0 && argc > 2) {
    r = vlog_delete((uint16_t)atoi(argv[2]));
    console_printf("entry del: %s\n", vlog_result_name(r));
  } else if (strcmp(sub, "gc") == 0) {
    console_printf("gc: %s\n", vlog_result_name(vlog_gc()));
  } else if (strcmp(sub, "stress") == 0 && argc > 2) {
    entry_stress((uint32_t)atoi(argv[2]));
  } else if (strcmp(sub, "txntest") == 0 && argc > 2) {
    entry_txn_test(strcmp(argv[2], "commit") == 0);
  } else if (strcmp(sub, "txncut") == 0 && argc > 2) {     /* test: the next restore stops before its commit */
    vlog_txn_test_cut(strcmp(argv[2], "on") == 0);
    console_printf("restore commit %s\n", strcmp(argv[2], "on") == 0 ? "will be cut (test)" : "normal");
  } else if (strcmp(sub, "stats") != 0) {
    console_puts("usage: entry [list | add <title> <user> <password> [url] | show <id> | type <id> [login|user|pass|code|name|address|<n>]"
                 " | actions <id> | exp <id> <unix>|+<d>|+<h>h|-<d>|off | del <id> | stats | gc | stress <n> | txntest stage|commit | txncut on|off]\n");
    return;
  }
  crypto_wipe(a, sizeof(a));
  print_vlog_stats();
}

/* Development console for TOTP. Codes are shown (they are one-time values);
 * the seeds never are. */
static void cmd_totp(int argc, char **argv)
{
  const char *sub = (argc > 1) ? argv[1] : "list";

  if (strcmp(sub, "test") == 0) {
    console_printf("otp self-test %s\n", otp_selftest(true) ? "PASSED" : "FAILED");
    return;
  }
  if (strcmp(sub, "add") == 0 && argc >= 4) {
    uint8_t secret[OTP_SECRET_MAX];
    size_t n = base32_decode(argv[3], secret, sizeof(secret));
    uint8_t digits = (uint8_t)((argc > 4) ? atoi(argv[4]) : 6);
    uint16_t period = (uint16_t)((argc > 5) ? atoi(argv[5]) : 30);
    otp_algo_t algo = OTP_SHA1;
    if (n == BASE32_ERROR || n == 0u || digits < 6u || digits > 8u || period == 0u ||
        (argc > 6 && !otp_algo_parse(argv[6], &algo))) {
      console_puts("usage: totp add <title> <base32-secret> [digits 6-8] [period s] [sha1|sha256|sha512]\n");
      crypto_wipe(secret, sizeof(secret));
      return;
    }
    uint8_t per[2] = { (uint8_t)period, (uint8_t)(period >> 8) }, alg = (uint8_t)algo;
    entry_field_desc_t f[5] = {
      { FIELD_TITLE, (uint16_t)strlen(argv[2]), argv[2] },
      { FIELD_TOTP_SECRET, (uint16_t)n, secret },
      { FIELD_TOTP_DIGITS, 1, &digits },
      { FIELD_TOTP_PERIOD, 2, per },
      { FIELD_TOTP_ALGO, 1, &alg },
    };
    uint16_t id = 0;
    vlog_result_t r = entry_write(&id, ENTRY_TOTP, f, 5);
    crypto_wipe(secret, sizeof(secret));
    console_printf("totp add: %s, id %u (%u-byte secret, %u digits, %u s, %s)\n", vlog_result_name(r), id,
                   (unsigned)n, digits, period, otp_algo_name(algo));
    return;
  }
  if (strcmp(sub, "list") != 0) {
    console_puts("usage: totp [list | add <title> <base32> [digits] [period] [algo] | test]\n");
    return;
  }

  uint32_t now;
  uint16_t ms;
  if (!rtc_clock_get_unix(&now, &ms)) {
    console_puts("clock not set (time set / inkvault_link.py time sync)\n");
    return;
  }
  if (vault_key() == NULL) {
    console_puts("vault locked\n");
    return;
  }
  console_printf("unix %lu\n", (unsigned long)now);
  for (uint16_t id = vlog_next(0); id != 0u; id = vlog_next(id)) {
    otp_entry_info_t inf;
    char title[ENTRY_FIELD_MAX + 1];
    uint16_t tl = 0;
    uint32_t code = 0;
    if (!otp_entry_code(id, now, &code, &inf)) continue;
    bool ok = true;
    uint8_t digits = inf.digits;
    uint16_t period = inf.period;
    otp_algo_t algo = inf.algo;
    (void)entry_field(id, FIELD_TITLE, title, ENTRY_FIELD_MAX, &tl);
    title[tl] = '\0';
    if (ok) {
      console_printf("  #%-3u %-16s %0*lu  %2lus left  (%s, %u digits, %u s)\n", id, title, digits,
                     (unsigned long)code, (unsigned long)(period - now % period), otp_algo_name(algo), digits, period);
    }
  }
}

/* Password generator: options (shared with the UI) and on-device checks.
 * The generated passwords themselves are never printed. */
static bool gen_rng(void *buf, size_t len) { return crypto_random(buf, len); }

static void gen_print(void)
{
  pwgen_opts_t o;
  char d[24], a[80];
  ui_gen_get_options(&o);
  pwgen_describe(&o, d, sizeof(d));
  console_printf("gen      %s (%s), %u bit", d, o.mode == PWGEN_WORDS ? "diceware, EFF 7776 words" : "chars",
                 pwgen_entropy_bits(&o));
  if (o.mode == PWGEN_CHARS) console_printf(", alphabet %u", pwgen_alphabet(&o, a));
  console_puts("\n");
}

static void gen_stats(uint32_t n)
{
  pwgen_opts_t o;
  char a[80], pw[PWGEN_OUT_MAX];
  static uint32_t cnt[128];
  size_t len;
  uint32_t total = 0, fails = 0, t0 = DWT->CYCCNT, worst = 0;
  ui_gen_get_options(&o);
  memset(cnt, 0, sizeof(cnt));
  for (uint32_t i = 0; i < n; i++) {
    uint32_t c0 = DWT->CYCCNT;
    if (!pwgen_generate(&o, gen_rng, pw, sizeof(pw), &len)) { fails++; continue; }
    uint32_t dc = DWT->CYCCNT - c0;
    if (dc > worst) worst = dc;
    for (size_t k = 0; k < len; k++) cnt[(uint8_t)pw[k] & 0x7Fu]++;
    total += (uint32_t)len;
  }
  crypto_wipe(pw, sizeof(pw));
  uint32_t cyc = DWT->CYCCNT - t0;
  console_printf("gen      %lu results, %lu failed, avg %lu us, worst %lu us\n", (unsigned long)n,
                 (unsigned long)fails, (unsigned long)(cyc / (SystemCoreClock / 1000000u) / (n ? n : 1u)),
                 (unsigned long)(worst / (SystemCoreClock / 1000000u)));
  if (o.mode == PWGEN_CHARS && total) {
    /* "every class present" makes small classes more frequent, so test
     * uniformity inside each class: chi2 should be close to df. */
    uint8_t m = pwgen_alphabet(&o, a);
    double chi = 0;
    uint32_t inside = 0;
    unsigned df = 0;
    for (uint8_t bit = 1; bit <= PWGEN_SYMBOLS; bit <<= 1) {
      uint32_t ct = 0, cn = 0;
      for (uint8_t i = 0; i < m; i++) {
        if (pwgen_class_of(a[i]) == bit) { ct += cnt[(uint8_t)a[i]]; cn++; }
      }
      if (cn == 0u) continue;
      double e = (double)ct / cn;
      for (uint8_t i = 0; i < m; i++) {
        if (pwgen_class_of(a[i]) != bit) continue;
        double dd = (double)cnt[(uint8_t)a[i]] - e;
        chi += dd * dd / e;
      }
      inside += ct;
      df += cn - 1u;
      console_printf("class %-2s %lu chars (%lu%%)\n", bit == PWGEN_LOWER ? "a" : bit == PWGEN_UPPER ? "A" : bit == PWGEN_DIGITS ? "0" : "#",
                     (unsigned long)ct, (unsigned long)(ct * 100u / total));
    }
    console_printf("chars    %lu, outside alphabet %lu, chi2 in classes %lu (df %u)\n", (unsigned long)total,
                   (unsigned long)(total - inside), (unsigned long)(chi + 0.5), df);
  }
  crypto_wipe(cnt, sizeof(cnt));
}

static void gen_timing(void)
{
  /* the wordlist lookup must take the same time for every index */
  static const uint16_t idx[] = { 0, 1, 3887, 7774, 7775 };
  uint16_t many[WORDLIST_MANY_MAX];
  char w[WORDLIST_MANY_MAX][WORDLIST_MAXLEN + 1u];
  uint32_t us = SystemCoreClock / 1000000u;
  for (unsigned i = 0; i < sizeof(idx) / sizeof(idx[0]); i++) {
    uint32_t c0 = DWT->CYCCNT;
    (void)wordlist_get(idx[i], w[0]);
    console_printf("word %4u  %lu cycles\n", idx[i], (unsigned long)(DWT->CYCCNT - c0));
  }
  for (uint8_t n = 1; n <= WORDLIST_MANY_MAX; n = (uint8_t)(n == 1u ? 6u : n + 4u)) {
    for (uint8_t j = 0; j < n; j++) many[j] = (uint16_t)(j * 777u);
    uint32_t c0 = DWT->CYCCNT;
    (void)wordlist_get_many(many, n, w);
    console_printf("%2u words in one pass  %lu us\n", n, (unsigned long)((DWT->CYCCNT - c0) / us));
  }
  crypto_wipe(w, sizeof(w));
}

static void cmd_gen(int argc, char **argv)
{
  const char *sub = (argc > 1) ? argv[1] : "";
  pwgen_opts_t o;
  ui_gen_get_options(&o);
  if (argc == 1) {
    gen_print();
  } else if (strcmp(sub, "stats") == 0) {
    gen_stats(argc > 2 ? (uint32_t)strtoul(argv[2], NULL, 0) : 1000u);
  } else if (strcmp(sub, "timing") == 0) {
    gen_timing();
  } else if (strcmp(sub, "default") == 0) {
    pwgen_defaults(&o);
    (void)ui_gen_set_options(&o);
    gen_print();
  } else if ((strcmp(sub, "len") == 0 || strcmp(sub, "words") == 0 || strcmp(sub, "set") == 0) && argc > 2) {
    if (strcmp(sub, "len") == 0) { o.mode = PWGEN_CHARS; o.length = (uint8_t)atoi(argv[2]); }
    else if (strcmp(sub, "words") == 0) { o.mode = PWGEN_WORDS; o.words = (uint8_t)atoi(argv[2]); }
    else {
      o.classes = 0;
      o.no_ambiguous = false;
      for (const char *c = argv[2]; *c; c++) {
        if (*c == 'a') o.classes |= PWGEN_LOWER;
        if (*c == 'A') o.classes |= PWGEN_UPPER;
        if (*c == '0') o.classes |= PWGEN_DIGITS;
        if (*c == '#') o.classes |= PWGEN_SYMBOLS;
        if (*c == 's') o.no_ambiguous = true;
      }
    }
    if (!ui_gen_set_options(&o)) console_puts("invalid options\n");
    gen_print();
  } else {
    console_puts("usage: gen [stats [n] | timing | default | len <8-64> | words <4-10> | set <aA0#s>]\n");
  }
}

static void cmd_ui(int argc, char **argv)
{
  const char *sub = (argc > 1) ? argv[1] : "";
  if (strcmp(sub, "geek") == 0) ui_set_geek(true);
  else if (strcmp(sub, "strict") == 0) ui_set_geek(false);
  else if (strcmp(sub, "tz") == 0 && argc > 2) {
    if (!ui_set_tz((int16_t)atoi(argv[2]))) console_puts("tz: -720..840 minutes, multiple of 15\n");
  }
  else if (strcmp(sub, "autolock") == 0 && argc > 2) ui_set_autolock((uint16_t)atoi(argv[2]));
  else if (strcmp(sub, "leds") == 0 && argc > 2) ui_set_leds(strcmp(argv[2], "off") != 0);
  else if (strcmp(sub, "sleep") == 0 && argc > 2) ui_set_sleep((uint16_t)atoi(argv[2]));
  else if (strcmp(sub, "usblock") == 0 && argc > 2) ui_set_usb_lock(strcmp(argv[2], "off") != 0);
  else if (strcmp(sub, "hostinfo") == 0 && argc > 2) ui_set_host_info(strcmp(argv[2], "off") != 0);
  else if (strcmp(sub, "qr") == 0 && argc > 2) {        /* ui qr <id> = the entry's site as a QR code */
    if (!ui_show_qr((uint16_t)atoi(argv[2]))) console_puts("locked, or the entry has no http(s) URL / too long\n");
  }
  else if (strcmp(sub, "host") == 0 && argc > 3) {     /* host status emulation: ui host <cpu> <ram> [code] */
    ui_host_status((uint8_t)atoi(argv[2]), (uint8_t)atoi(argv[3]), argc > 4 ? (uint8_t)atoi(argv[4]) : 0u);
  }
  else if (strcmp(sub, "idle") == 0 && argc > 2) {
    if (strcmp(argv[2], "now") == 0) ui_idle_now(); else ui_set_idle((uint16_t)atoi(argv[2]));
  }
  else if (strcmp(sub, "full") == 0 && argc > 2) {
    uint8_t m = strcmp(argv[2], "normal") == 0 ? SETTINGS_FULL_NORMAL : strcmp(argv[2], "off") == 0 ? SETTINGS_FULL_OFF
              : strcmp(argv[2], "rare") == 0 ? SETTINGS_FULL_RARE : 0xFFu;
    if (!ui_set_full_refresh(m)) console_puts("ui full rare|normal|off\n");
  }
  else if (strcmp(sub, "lock") == 0) ui_lock();
  else if (strcmp(sub, "refresh") == 0) ui_refresh_entries();
  else if (strcmp(sub, "open") == 0 && argc > 2) {
    if (!ui_open_entry((uint16_t)atoi(argv[2]))) console_puts("vault is locked\n");
  }
  else if (strcmp(sub, "anim") == 0) {
    const char *op = argc > 2 ? argv[2] : "";
    bool ok = true;
    if (strcmp(op, "play") == 0) ok = ui_anim_play(argc > 3 ? (uint8_t)atoi(argv[3]) : 1u);
    else if (strcmp(op, "hold") == 0 && argc > 3) ok = ui_anim_freeze(atoi(argv[3]));
    else if (op[0] != '\0') { console_puts("usage: ui anim [play [loops] | hold <step>]\n"); return; }
    if (!ok) console_puts("no animation on this screen (geek mode) or bad step\n");
    ui_anim_status();
    return;
  }
  else if (strcmp(sub, "grid") == 0) {
    char g[17];
    ui_debug_grid(g);
    console_printf("grid %s\n", g[0] ? g : "-");
    return;
  }
  else if (argc > 1) {
    console_puts("usage: ui [geek|strict | tz <minutes> | autolock <s, 0 = off> | leds on|off | sleep <s, 0 = off> | idle <s, 0 = off>|now | usblock on|off | hostinfo on|off | host <cpu> <ram> [code] | qr <id> | full rare|normal|off | lock | refresh | open <id> | grid | anim [play [n]|hold <step>]]\n");
    return;
  }
  console_printf("ui       screen %s, mode %s, tz %+d min, autolock %u s, idle %u s, leds %s, full refresh %s, "
                 "usb lock %s, host info %s\n",
                 ui_screen_name(), ui_geek() ? "geek" : "strict", ui_tz(), ui_autolock(), ui_idle_timeout(),
                 ui_leds() ? "on" : "off", settings_full_str(ui_full_refresh()), ui_usb_lock() ? "on" : "off",
                 ui_host_info() ? "on" : "off");
  console_printf("settings word %08lX in the vault state record%s\n", (unsigned long)vault_settings(),
                 vault_state() == VAULT_NONE ? " (no vault: defaults, not stored)" : "");
}

/* Backup words and transfers. The words are never printed here. */
static void cmd_backup(int argc, char **argv)
{
  const char *sub = (argc > 1) ? argv[1] : "status";
  if (strcmp(sub, "bench") == 0) {
    uint32_t n = argc > 2 ? (uint32_t)atoi(argv[2]) : 1000u;
    uint8_t u[CRYPTO_SHA256_LEN] = { 0 };
    static const char pass[] = "abacus abdomen abdominal abide abiding ability";
    uint32_t t0 = HAL_GetTick();
    for (uint32_t i = 0; i < n; i++) (void)crypto_hmac_sha256(pass, sizeof(pass) - 1u, u, sizeof(u), u);
    uint32_t ms = HAL_GetTick() - t0;
    console_printf("%lu HMAC-SHA256 in %lu ms; %u iterations take ~%lu ms\n", (unsigned long)n, (unsigned long)ms,
                   BACKUP_ITERATIONS, (unsigned long)(n ? (uint64_t)ms * BACKUP_ITERATIONS / n : 0u));
    return;
  }
  if (vault_key() == NULL) {
    console_puts("vault locked\n");
    return;
  }
  if (strcmp(sub, "words") == 0) {
    console_printf("backup words setup: %s\n", ui_open_backup() ? "on screen" : "not possible");
  } else if (strcmp(sub, "forget") == 0 && argc > 2 && strcmp(argv[2], "yes") == 0) {
    backup_abort();
    console_printf("backup key: %s\n", vlog_result_name(vlog_sys_delete()));
  } else if (strcmp(sub, "status") == 0) {
    console_printf("backup words: %s, %u entries, export %s, restore %s\n", backup_key_exists() ? "set" : "none",
                   backup_entry_count(), backup_export_active() ? "running" : "-",
                   backup_restore_active() ? "running" : "-");
  } else {
    console_puts("usage: backup [status | words | bench [n] | forget yes]\n");
  }
}

static void cmd_sleep(int argc, char **argv)
{
  if (argc > 1 && strcmp(argv[1], "now") == 0) {
    if (vault_state() == VAULT_UNLOCKED) {
      console_puts("lock the vault first ('ui lock')\n");
      return;
    }
    console_puts("sleeping when the display is idle; press BTN4 (or reset) to wake\n");
    ui_sleep_now();
    return;
  }
  if (argc > 1) {
    console_puts("usage: sleep [now]\n");
    return;
  }
  console_printf("sleep    after %u s idle (0 = off), idle now %lu s, this start: %s\n",
                 ui_sleep_timeout(), (unsigned long)(power_idle_ms() / 1000u),
                 power_woke_from_standby() ? "wake-up from standby" : "reset / power-on");
}

static void cmd_reset(int argc, char **argv)
{
  (void)argc; (void)argv;
  console_puts("resetting...\n");
  HAL_Delay(20);
  NVIC_SystemReset();
}

static void cmd_usb(int argc, char **argv)
{
  if (argc > 1 && strcmp(argv[1], "stop") == 0) {
    usb_stop();
  } else if (argc > 1 && strcmp(argv[1], "start") == 0) {
    if (!usb_start()) console_puts("usb start failed\n");
  } else if (argc > 1) {
    console_puts("usage: usb [start|stop]\n");
    return;
  }
  usb_stats_t u;
  usb_get_stats(&u);
  console_printf("usb      %s, %s, addr %u, config %u%s\n", u.started ? "started" : "stopped",
                 usb_is_configured() ? "CONFIGURED" : "not configured", u.address, u.config,
                 u.suspended ? ", suspended" : "");
  console_printf("events   resets %lu, setups %lu, stalls %lu, suspends %lu\n", (unsigned long)u.resets,
                 (unsigned long)u.setups, (unsigned long)u.stalls, (unsigned long)u.suspends);
  uint8_t leds = usb_kbd_host_leds();
  console_printf("kbd      host LEDs num %s caps %s scroll %s, char delay %u ms, %s, skipped %lu\n",
                 (leds & USB_KBD_LED_NUM) ? "on" : "off", (leds & USB_KBD_LED_CAPS) ? "on" : "off",
                 (leds & USB_KBD_LED_SCROLL) ? "on" : "off", usb_kbd_get_char_delay(),
                 usb_kbd_busy() ? "typing" : "idle", (unsigned long)usb_kbd_skipped());
  link_stats_t ls;
  link_get_stats(&ls);
  console_printf("link     companion port %s, frames ok %lu, bad %lu, overflow %lu, dropped %lu\n",
                 usb_cdc_connected(USB_CDC_LINK) ? "open" : "closed", (unsigned long)ls.frames_ok,
                 (unsigned long)ls.frames_bad, (unsigned long)ls.overflows,
                 (unsigned long)usb_cdc_dropped(USB_CDC_LINK));
  console_printf("console  USB console port %s, dropped %lu\n", usb_cdc_connected(USB_CDC_CONSOLE) ? "open" : "closed",
                 (unsigned long)usb_cdc_dropped(USB_CDC_CONSOLE));
}

/* identity: profiles (title, kind, which fields are set; never values). */
static void cmd_identity(int argc, char **argv)
{
  static const char *const names[] = { "given", "family", "full", "street", "city", "postal", "country",
                                       "phone", "email", "birth", "id" };
  (void)argc; (void)argv;
  if (vault_key() == NULL) {
    console_puts("vault locked\n");
    return;
  }
  unsigned count = 0;
  for (uint16_t id = vlog_next(0); id != 0u; id = vlog_next(id)) {
    uint8_t type = 0, kind = 0;
    uint16_t l = 0;
    char title[32], set[96];
    uint32_t tags;
    if (!vlog_exists(id, &type, NULL) || type != ENTRY_IDENTITY) continue;
    if (entry_summary(id, &tags, title, sizeof(title) - 1u, &l) != VLOG_OK) l = 0;
    title[l] = '\0';
    (void)entry_field(id, FIELD_ID_PROFILE, &kind, 1, &l);
    size_t n = 0;
    set[0] = '\0';
    for (uint8_t t = FIELD_ID_GIVEN; t <= FIELD_ID_NUMBER; t++) {
      char v[ENTRY_FIELD_MAX];
      uint16_t vl = 0;
      if (entry_field(id, (entry_field_t)t, v, sizeof(v), &vl) == VLOG_OK && vl && n + 10u < sizeof(set)) {
        n += (size_t)snprintf(set + n, sizeof(set) - n, "%s%s", n ? " " : "", names[t - FIELD_ID_GIVEN]);
      }
      crypto_wipe(v, sizeof(v));
    }
    console_printf("  #%-3u %-16s %-8s %s\n", id, title, kind == 1u ? "personal" : kind == 2u ? "work" : "?", set);
    count++;
  }
  console_printf("%u identity profiles (values are never printed)\n", count);
}

/* pair [test]: encrypted link state (no keys); test = P-256 on the PKA self-test. */
static void cmd_pair(int argc, char **argv)
{
  char line[96];
  if (argc > 1 && strcmp(argv[1], "test") == 0) {
    uint32_t t0 = HAL_GetTick();
    bool ok = ecc_p256_selftest();
    console_printf("p256     self-test %s (%lu ms: G check, point check, 2 key pairs, 2 ECDH)\n", ok ? "passed" : "FAILED",
                   (unsigned long)(HAL_GetTick() - t0));
  }
#if INKVAULT_SECURE_LINK
  if (argc > 1 && strcmp(argv[1], "forget") == 0) {
    bool ok = link_pairs_forget();
    if (ok) link_secure_end();
    console_printf("paired computers: %s\n", ok ? "forgotten" : "ERROR");
  }
  link_pair_info_t l[LINK_PAIRS_MAX];
  uint8_t n = link_pairs_list(l);
  for (uint8_t i = 0; i < n; i++) {
    console_printf("pair %u   id %02X%02X%02X%02X.. created %lu\n", (unsigned)(i + 1u), l[i].id[0], l[i].id[1],
                   l[i].id[2], l[i].id[3], (unsigned long)l[i].created);
  }
#endif
  link_secure_status(line, sizeof(line));
  console_printf("%s\n", line);
}

/* fill [stop]: state of the companion fill (no values); stop ends it. */
static void cmd_fill(int argc, char **argv)
{
  char line[120];
  if (argc > 1 && strcmp(argv[1], "stop") == 0) {
    link_fill_cancel();
  } else if (argc > 1) {
    console_puts("usage: fill [stop]\n");
    return;
  }
  link_fill_status(line, sizeof(line));
  console_printf("%s\n", line);
}

/* type <text>: the raw rest of the line; \n \t \\ escapes. */
static void cmd_type(int argc, char **argv)
{
  (void)argc; (void)argv;
  char buf[96];
  size_t n = 0;
  for (const char *p = console_rest(); *p && n < sizeof(buf); p++) {
    char c = *p;
    if (c == '\\' && p[1] != '\0') {
      p++;
      c = (*p == 'n') ? '\n' : (*p == 't') ? '\t' : *p;
    }
    buf[n++] = c;
  }
  if (n == 0) {
    console_puts("usage: type <text>   (\\n = Enter, \\t = Tab; host must use the US layout)\n");
    return;
  }
  if (!usb_is_configured()) {
    console_puts("usb not configured\n");
    return;
  }
  size_t q = usb_kbd_type(buf, n);
  memset(buf, 0, sizeof(buf));
  console_printf("typing %u of %u chars\n", (unsigned)q, (unsigned)n);
}

static void cmd_msc(int argc, char **argv)
{
  const char *sub = (argc > 1) ? argv[1] : "";
  if (strcmp(sub, "ro") == 0) {
    usb_msc_set_write_protect(true);
  } else if (strcmp(sub, "rw") == 0) {
    usb_msc_set_write_protect(false);
  } else if (strcmp(sub, "eject") == 0) {
    ramdisk_hide();
  } else if (strcmp(sub, "insert") == 0) {
    if (!ramdisk_show()) console_puts("vault is locked: the drive appears only while unlocked\n");
  } else if (argc > 1) {
    console_puts("usage: msc [ro|rw|eject|insert]\n");
    return;
  }
  msc_stats_t m;
  usb_msc_get_stats(&m);
  console_printf("msc      medium %s (%s), %s, RAM disk %u KB; commands %lu, read %lu, written %lu blocks, errors %lu, last op 0x%02X\n",
                 usb_msc_present() ? "present" : "ejected", ramdisk_gate_state(), usb_msc_write_protected() ? "read-only" : "WRITABLE",
                 (unsigned)(RAMDISK_BLOCKS / 2u), (unsigned long)m.commands, (unsigned long)m.blocks_read,
                 (unsigned long)m.blocks_written, (unsigned long)m.errors, m.last_opcode);
}

static void cmd_kbd(int argc, char **argv)
{
  if (argc > 2 && strcmp(argv[1], "delay") == 0) {
    usb_kbd_set_char_delay((uint16_t)atoi(argv[2]));
  } else if (argc > 2 && strcmp(argv[1], "settle") == 0) {
    usb_kbd_set_mod_settle((uint16_t)atoi(argv[2]));
  } else if (argc > 2 && strcmp(argv[1], "gap") == 0) {
    usb_kbd_set_report_gap((uint16_t)atoi(argv[2]));
  } else if (argc > 1 && strcmp(argv[1], "abort") == 0) {
    usb_kbd_abort();
  } else if (argc > 1) {
    console_puts("usage: kbd [delay <ms>|gap <ms>|settle <ms>|abort]\n");
    return;
  }
  console_printf("kbd char delay %u ms, report gap %u ms, modifier settle %u ms, %s\n",
                 usb_kbd_get_char_delay(), usb_kbd_get_report_gap(), usb_kbd_get_mod_settle(),
                 usb_kbd_busy() ? "typing" : "idle");
}

static const console_cmd_t commands[] = {
  { "help",  "this list",                                     cmd_help },
  { "info",  "firmware, UID, clock, display status",          cmd_info },
  { "btn",   "[timing|double|raw] buttons, gesture settings", cmd_btn },
  { "time",  "[set <unix>|set YYYY-MM-DD HH:MM:SS] RTC (UTC)", cmd_time },
  { "epd",   "full|fast|pattern|clear|restore|lut|auto|init|sleep", display_cmd_epd },
#if INKVAULT_CCID
  { "ccid",  "[status|pub|selftest|gen|pinreset|apdu <hex>] smart card", ccid_cmd },
#endif
#if INKVAULT_GAMES
  { "tetris", "[start|state|quit] falling-blocks game (menu)", tetris_cmd },
#endif
  { "selftest", "crypto known-answer tests",                 cmd_selftest },
  { "fault", INKVAULT_DEV_COMMANDS ? "[clear|test read|undef|stack|irq] last fault, stack use"
                                   : "[clear] last fault, stack use", fault_cmd },
#if INKVAULT_DEV_COMMANDS   /* development only: emulate buttons, read/type secrets, change the vault; never in the demo build */
  { "press", "<1-4> emulate a click",                         cmd_press },
  { "long",  "<1-4> [ms] emulate a long press",               cmd_long },
  { "double","<1-4> emulate a double click",                  cmd_double },
  { "chord", "<a> <b> [ms] emulate a two-button chord",       cmd_chord },
  { "led",   "[red|blue|all <mode>|flash [n]] status LEDs",   cmd_led },
  { "rot",   "<0-3> [m] screen rotation, m = mirror",         display_cmd_rot },
  { "fb",    "dump the frame buffers (dev: tools/fb_png.py)", display_cmd_fb },
  { "usb",   "[start|stop] USB device status",               cmd_usb },
  { "type",  "<text> type on the host via USB keyboard (US)",  cmd_type },
  { "fill",  "[stop] companion fill state (link v4 FILL)",     cmd_fill },
  { "pair",  "[test|forget] encrypted link, paired computers / P-256 self-test / forget all", cmd_pair },
  { "identity", "identity profiles (fields set, no values)",     cmd_identity },
  { "msc",   "[ro|rw|eject|insert] USB drive (RAM disk)",     cmd_msc },
  { "kbd",   "[delay|gap|settle <ms>|abort] keyboard typing",   cmd_kbd },
  { "rng",   "[n] n random bytes (hex, test only)",            cmd_rng },
  { "icache","[on|off] instruction cache (debug)",            cmd_icache },
  { "vault", "[create|unlock <PIN>|lock|pin <NEW>|wipe yes]",   cmd_vault },
  { "totp",  "[list|add <title> <base32> ...|test] TOTP codes", cmd_totp },
  { "entry", "[list|add|show|type|del|stats|gc|stress] entries", cmd_entry },
  { "audit", "[n] newest audit records (no secrets)",       cmd_audit },
  { "backup","[status|words|bench [n]|forget yes] backup words", cmd_backup },
  { "nvm",   "[test [page]|dump <off> [len]] flash bank 2",   cmd_nvm },
  { "dfu",   "[enter] boot info / reboot into USB DFU",        cmd_dfu },
  { "gen",   "[stats [n]|timing|len|words|set] password generator", cmd_gen },
  { "ui",    "[geek|strict|tz|autolock|idle|leds|lock|refresh|open|grid|anim] UI", cmd_ui },
  { "sleep", "[now] standby status / sleep now (BTN4 wakes)",   cmd_sleep },
  { "reset", "software reset",                                cmd_reset },
#endif
};

/* ------------------------------------------------------------------ */

static void handle_buttons(void)
{
  button_evt_t e;
  while (buttons_get_event(&e)) {
    const char *src = e.virtual_src ? " (uart)" : "";
    if (e.type == BTN_EVT_DOWN) {
      st.presses[e.button - 1u]++;
    }
    display_user_input();
    if (st.raw_log || (e.type != BTN_EVT_DOWN && e.type != BTN_EVT_UP)) {
      console_printf("[btn] %s B%u (mask 0x%X)%s\n", buttons_evt_name(e.type), e.button, e.mask, src);
    }
    ui_event(&e);
  }
}

void app_run(void)
{
  fault_stack_paint();  /* first: measures the deepest stack use from here on */
  boot_clear_empty();   /* we run, so the flash is not empty (see boot_dfu.h) */
  power_init();         /* Standby flags, release the I/O retention */
  memset(&st, 0, sizeof(st));
  console_init(commands, sizeof(commands) / sizeof(commands[0]));
  console_printf("\n\n=== %s v%s ===\n", FW_NAME, FW_VERSION);
  if (power_woke_from_standby()) {
    console_printf("[power] woke from standby (wake-up flags 0x%02lX)\n", (unsigned long)power_wake_flags());
  }
  console_printf("SYSCLK %lu Hz, type 'help'\n", (unsigned long)HAL_RCC_GetSYSCLKFreq());

  rtc_clock_start_t rs = rtc_clock_init();
  console_printf("[rtc] %s\n", rs == RTC_CLOCK_KEPT ? "running, time kept"
                              : rs == RTC_CLOCK_STARTED ? "started, time not set ('time set')" : "INIT ERROR");
  if (rtc_clock_is_set()) {
    print_time();
  }
  if (fault_init()) {   /* after rtc_clock_init: the record is in TAMP backup registers */
    console_puts("[fault] last reset: ");
    fault_print(fault_last());
  }

  /* Crypto known-answer tests: a failure will block unlock. */
  st.crypto_ok = crypto_selftest(false) && otp_selftest(false);
  console_printf("[crypto] self-test %s\n", st.crypto_ok ? "passed" : "FAILED (run 'selftest')");
  vault_init(st.crypto_ok);
  console_printf("[vault] %s, attempts left %u\n", vault_state_name(vault_state()), vault_attempts_left());

  leds_init();

  /* USB: HID keyboard + CDC; development builds mirror the console on a second CDC port
   * (the demo build has no USB console at all). */
#if INKVAULT_USB_CONSOLE
  console_set_aux(usb_cdc_console_read, usb_cdc_console_write);
#endif
  usb_msc_set_disk(ramdisk_init());       /* read-only by default; medium only while unlocked */
  usb_msc_set_present(false);
  console_printf("[usb] %s\n", usb_start() ? "started" : "START FAILED");

  buttons_init();
  display_init();
  ui_init(st.crypto_ok);

  /* DWT cycle counter: measures the longest main-loop iteration. */
  CoreDebug->DEMCR |= CoreDebug_DEMCR_TRCENA_Msk;
  DWT->CYCCNT = 0;
  DWT->CTRL |= DWT_CTRL_CYCCNTENA_Msk;

  console_puts("> ");
  for (;;) {
    uint32_t t0 = DWT->CYCCNT;
    buttons_poll();
    handle_buttons();
    console_poll();
    ui_tick();
    display_poll();
    leds_poll();
    usb_poll();
    link_poll();
    ramdisk_gate_poll();
    uint32_t dt = DWT->CYCCNT - t0;
    if (st.loop_reset) {
      st.loop_reset = false;
      st.loop_max_cycles = 0;
    } else if (dt > st.loop_max_cycles) {
      st.loop_max_cycles = dt;
    }
  }
}
