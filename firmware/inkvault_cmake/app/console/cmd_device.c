/* Console commands: clock, self-tests, and (development builds) button emulation, LEDs,
 * DFU, cache, RNG, UI, standby, USB, typing, drive and keyboard settings. */
#include "cycles.h"
#include "kconfirm.h"
#include "cmds.h"
#include "mpu.h"
#include "sandbox.h"
#include "pvd.h"
#include "tamp.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "audit.h"
#include "build_info.h"
#include "autotype.h"
#include "backup.h"
#include "boot_dfu.h"
#include "bootupd.h"
#include "buttons.h"
#include "console.h"
#include "crc32.h"
#include "crypto.h"
#include "devfp.h"
#include "devproof.h"
#include "display.h"
#include "epd_ssd1680.h"
#include "fault.h"
#include "fp_art.h"
#include "leds.h"
#include "link.h"
#include "link_fill.h"
#include "link_pairs.h"
#include "link_secure.h"
#include "ecc_p256.h"
#include "main.h"
#include "kernel.h"
#include "nvm.h"
#include "vdrive.h"
#include "rtc_clock.h"
#include "base32.h"
#include "entries.h"
#include "otp.h"
#include "otp_entry.h"
#include "power.h"
#include "pwgen.h"
#include "wordlist.h"
#if INKVAULT_GAMES
#include "stack.h"
#endif
#include "usb.h"
#include "settings.h"
#include "ui.h"
#include "vault.h"
#include "version.h"
#include "vlog.h"

void print_time(void)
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

#if INKVAULT_DEV_COMMANDS
/* "-12.5" -> -1250 (hundredths); at most two decimals. */
static bool parse_centi(const char *t, int32_t *out)
{
  bool neg = false;
  int32_t v = 0, frac = 0, fd = 0;
  if (*t == '-' || *t == '+') neg = (*t++ == '-');
  if (*t < '0' || *t > '9') return false;
  while (*t >= '0' && *t <= '9') {
    v = v * 10 + (*t++ - '0');
    if (v > 100000) return false;
  }
  if (*t == '.') {
    t++;
    while (*t >= '0' && *t <= '9' && fd < 2) { frac = frac * 10 + (*t++ - '0'); fd++; }
    while (*t >= '0' && *t <= '9') t++;
  }
  if (*t != '\0') return false;
  if (fd == 1) frac *= 10;
  *out = (v * 100 + frac) * (neg ? -1 : 1);
  return true;
}
#endif

void cmd_time(int argc, char **argv)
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
#if INKVAULT_DEV_COMMANDS
    bool ok = rtc_clock_set_unix(unix_s);         /* the console is the owner here (development build) */
#else
    bool ok = rtc_clock_set_app(unix_s);          /* not reached: the demo build's clock is read-only */
#endif
    if (!ok) {
      console_puts("time set failed (range 2000..2099)\n");
      return;
    }
  } else if (argc >= 2 && strcmp(argv[1], "cal") == 0) {
#if INKVAULT_DEV_COMMANDS
    if (argc >= 3) {
      int32_t v;
      if (!parse_centi(argv[2], &v) || !rtc_clock_cal_set(v)) {
        console_puts("bad calibration (ppm, -487.00 .. +488.28, e.g. 'time cal -12.5')\n");
        return;
      }
    }
#endif
    int32_t c = rtc_clock_cal_get();
    int32_t a = c < 0 ? -c : c;
    console_printf("cal      %s%ld.%02ld ppm (%s; rtc_cal.py measures the drift)\n", c < 0 ? "-" : "+",
                   (long)(a / 100), (long)(a % 100), c == 0 ? "not calibrated" : "smooth calibration");
    return;
  } else if (argc > 1) {
    console_puts("usage: time | time set <unix> | time set YYYY-MM-DD HH:MM:SS | time cal [<ppm>]\n");
    return;
  }
  print_time();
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

/* Speed of the crypto primitives on 1 KB (cycle timer, cycles.h): average per call. */
static void crypto_bench(void)
{
  static uint8_t buf[1024], out[1024];
  uint8_t key[32] = { 1 }, nonce[12] = { 2 }, tag[16], h[32];
  const uint32_t n = 32u, mhz = SystemCoreClock / 1000000u;
  uint32_t c0 = cycles_now();
  for (uint32_t i = 0; i < n; i++) (void)crypto_gcm_encrypt(key, nonce, NULL, 0, buf, out, sizeof(buf), tag);
  uint32_t enc = (cycles_now() - c0) / n / mhz;
  c0 = cycles_now();
  for (uint32_t i = 0; i < n; i++) (void)crypto_gcm_decrypt(key, nonce, NULL, 0, out, buf, sizeof(buf), tag);
  uint32_t dec = (cycles_now() - c0) / n / mhz;
  c0 = cycles_now();
  for (uint32_t i = 0; i < n; i++) (void)crypto_random(buf, sizeof(buf));
  uint32_t rng = (cycles_now() - c0) / n / mhz;
  c0 = cycles_now();
  for (uint32_t i = 0; i < n; i++) (void)crypto_sha256(buf, sizeof(buf), h);
  uint32_t sha = (cycles_now() - c0) / n / mhz;
  crypto_wipe(buf, sizeof(buf));
  crypto_wipe(out, sizeof(out));
  console_printf("bench    1 KB: AES-256-GCM encrypt %lu us, decrypt %lu us, RNG %lu us, SHA-256 %lu us\n",
                 (unsigned long)enc, (unsigned long)dec, (unsigned long)rng, (unsigned long)sha);
}

void cmd_selftest(int argc, char **argv)
{
  if (argc > 1 && strcmp(argv[1], "bench") == 0) {
    crypto_bench();
    return;
  }
  if (argc > 2 && strcmp(argv[1], "gcm") == 0) {
    gcm_stress((uint32_t)atoi(argv[2]));
    return;
  }
  uint32_t t0 = HAL_GetTick();
  crypto_selftest(true);
  (void)otp_selftest(true);
  console_printf("(%lu ms)\n", (unsigned long)(HAL_GetTick() - t0));
}

/* tamp [clear|test ext|rtc|debug]: tamper detection state and the last event. */
void cmd_tamp(int argc, char **argv)
{
  char names[96];
  if (argc > 1 && strcmp(argv[1], "clear") == 0) {
    tamp_forget();
    console_puts("tamper record cleared\n");
    return;
  }
#if INKVAULT_DEV_COMMANDS
  if (argc > 2 && strcmp(argv[1], "test") == 0) {
    if (strcmp(argv[2], "ext") == 0) {
      console_puts("simulated tamper input: hardware erase of the device secrets, then wipe and reset ...\n");
      console_flush();
      tamp_test_ext();
    }
    if (strcmp(argv[2], "rtc") == 0) {
      console_puts(tamp_test_rtc_overflow()
                   ? "clock set to 2099-12-31 23:59:58 UTC: the calendar overflows in 2 s (then 'time set')\n"
                   : "could not set the clock\n");
      return;
    }
    if (strcmp(argv[2], "debug") == 0) {
      tamp_test_debug();
      console_puts("debug-access tamper on until the next start\n");
      return;
    }
    console_puts("usage: tamp test ext|rtc|debug\n");
    return;
  }
#endif
  console_printf("tamp     on: %s\n", tamp_source_names(tamp_enabled_sources(), names, sizeof(names)));
  console_printf("flags    %s\n", tamp_source_names(tamp_status(), names, sizeof(names)));
  console_puts("last     ");
  tamp_print(tamp_last());
}

static void put_hex(const char *label, const uint8_t *b, uint32_t n)
{
  console_printf("%s", label);
  for (uint32_t i = 0; i < n; i++) console_printf("%02x", b[i]);
  console_puts("\n");
}

static int hexval(char c)
{
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

/* fp proof [64 hex digits]: the device proof (crypto/devproof.h) for a challenge (default 00 01 .. 1f). Public:
 * the proof key and a signature that covers only the challenge. */
static void fp_proof(int argc, char **argv)
{
  uint8_t chal[DEVPROOF_CHALLENGE], ans[DEVPROOF_ANSWER];
  for (uint32_t i = 0; i < sizeof(chal); i++) chal[i] = (uint8_t)i;
  if (argc > 2) {
    if (strlen(argv[2]) != 2u * sizeof(chal)) { console_puts("fp proof: 64 hex digits\n"); return; }
    for (uint32_t i = 0; i < sizeof(chal); i++) {
      int hi = hexval(argv[2][2 * i]), lo = hexval(argv[2][2 * i + 1]);
      if (hi < 0 || lo < 0) { console_puts("fp proof: 64 hex digits\n"); return; }
      chal[i] = (uint8_t)(hi << 4 | lo);
    }
  }
  uint32_t t0 = HAL_GetTick();
  bool ok = devproof_answer(chal, ans);
  uint32_t ms = HAL_GetTick() - t0;
  if (!ok) { console_puts("proof    failed (SAES/HASH/PKA)\n"); return; }
  put_hex("chal     ", chal, sizeof(chal));
  put_hex("key      ", ans, DEVPROOF_PUB);
  put_hex("sig      ", ans + DEVPROOF_PUB, 64u);
  console_printf("proof    %lu ms\n", (unsigned long)ms);
}

/* Device fingerprint (public, the same on the lock and about screens): code and picture; "fp proof": the device
 * proof a paired computer checks. */
void cmd_fp(int argc, char **argv)
{
  if (argc > 1 && strcmp(argv[1], "proof") == 0) {
    fp_proof(argc, argv);
    return;
  }
  uint8_t fp[DEVFP_LEN];
  if (!devfp_get(fp)) {
    console_puts("fp       not available (SAES/HASH failed)\n");
    return;
  }
  char code[FP_CODE_SIZE];
  fp_code(fp, code);
  console_printf("fp       %s (device fingerprint, from the hardware unique key)\n", code);
  uint32_t p = fp_pattern(fp);
  for (int r = 0; r < FP_GRID; r++) {
    char row[2 * FP_GRID + 1];
    for (int c = 0; c < FP_GRID; c++) {
      row[2 * c] = row[2 * c + 1] = fp_cell(p, r, c) ? '#' : '.';
    }
    row[2 * FP_GRID] = '\0';
    console_printf("         %s\n", row);
  }
}

/* pvd [test]: supply monitor state; test = raise the interrupt by software (locks the vault). */
void cmd_pvd(int argc, char **argv)
{
#if INKVAULT_DEV_COMMANDS
  if (argc > 1 && strcmp(argv[1], "test") == 0) {
    console_puts("simulating a supply drop ...\n");
    pvd_simulate();
    return;
  }
#else
  (void)argc; (void)argv;
#endif
  console_printf("pvd      %s, VDD %s the threshold (about 2.93 V falling)\n",
                 pvd_enabled() ? "on" : "OFF", pvd_low() ? "BELOW" : "above");
  uint32_t last = pvd_last_ms();
  if (pvd_events() == 0u) console_puts("drops    none since start\n");
  else console_printf("drops    %lu since start, last at uptime %lu ms\n",
                      (unsigned long)pvd_events(), (unsigned long)last);
}

/* mpu [test ramexec|nullwrite]: the regions; test = provoke a violation (the fault trap wipes
 * SRAM and resets, 'fault' shows the record). Never a write to flash, OTP or option bytes. */
#if INKVAULT_DEV_COMMANDS
/* Sandboxed test bodies (unprivileged): each must fault. */
static uint32_t sbx_read_secret(void *arg)
{
  (void)arg;
  return *(volatile uint32_t *)SRAM2_BASE;           /* application secrets (frames, fill values) */
}

static uint32_t sbx_app_ram(void *arg)
{
  (void)arg;
  return *(volatile uint32_t *)(sandbox_base() + SANDBOX_SIZE);   /* the application's RAM after the arena */
}

static uint32_t sbx_peripheral(void *arg)
{
  (void)arg;
  return USART2->ISR;                                /* any peripheral */
}

static uint32_t sbx_svc(void *arg)
{
  (void)arg;
  __asm volatile("svc #0x5B");                       /* privilege back from the wrong place */
  return 0;
}

static uint32_t sbx_ok(void *arg)
{
  uint32_t *w = (uint32_t *)arg;
  return w[0] + w[1];                                /* own arena: allowed */
}
#endif

/* Kernel call names by number (kapi.h), for 'mpu calls'. */
#define KAPI(no, name, ...) [no] = #name,
static const char *const kcall_names[256] = {
#include "kapi.h"
};
#undef KAPI

static void mpu_calls(bool reset)
{
  static uint32_t top[2 * 12];
  uint32_t n = kernel_call_top(top, sizeof(top), reset);
  console_printf("kernel calls by number since the last 'mpu calls reset' (%lu in all):\n",
                 (unsigned long)kernel_calls());
  for (uint32_t i = 0; i < n; i++) {
    const char *name = kcall_names[top[2u * i] & 0xFFu];
    console_printf("  %3lu %-26s %lu\n", (unsigned long)top[2u * i], name ? name : "?", (unsigned long)top[2u * i + 1u]);
  }
}

/* The kernel's own confirmation (kconfirm.h): state; in development builds "kc test" checks that the
 * application cannot approve by itself. */
void cmd_kc(int argc, char **argv)
{
  uint32_t st = kconfirm_status();
  console_printf("kconfirm: %s op %lu, %s, button pins %s, band %s\n", (st & 1u) ? "armed" : "not armed",
                 (unsigned long)((st >> 8) & 0xFFu), (st & 2u) ? "held" : "no hold",
                 (st & 4u) ? "locked" : "NOT LOCKED", (st & 8u) ? "shown" : "not shown");
#if INKVAULT_DEV_COMMANDS
  /* kc band <op> [arg]: arm as a screen would and refresh: the kernel's band appears at the top */
  if (argc >= 3 && strcmp(argv[1], "band") == 0) {
    kconfirm_arm((uint32_t)atoi(argv[2]), argc > 3 ? (uint32_t)strtoul(argv[3], NULL, 0) : 0u);
    display_request(false);
    console_puts("kc band: armed, the next refresh shows the band\n");
    return;
  }
  if (argc >= 2 && strcmp(argv[1], "cancel") == 0) {
    kconfirm_cancel();
    display_request(false);
    console_puts("kc: cancelled, the next refresh takes the band away\n");
    return;
  }
  if (argc < 2 || strcmp(argv[1], "test") != 0) return;
  if (vault_key() == NULL) {
    console_puts("kc test: unlock the vault first\n");
    return;
  }
  kconfirm_cancel();
  unsigned refused = 0, total = 0;
  /* 1. B4's pin: the application has no GPIO access at all (mpu.h; `mpu test gpio` shows the fault), and the
   *    kernel locked the pin's configuration (kconfirm.c) */
  console_puts("kc test: PA0 from the application: no GPIO access (MPU), configuration locked\n");
  /* 2. delete an entry without a hold (a new test entry, removed afterwards with the console's grant) */
  static char title[] = "kc test";
  entry_field_desc_t f = { FIELD_TITLE, (uint16_t)strlen(title), title };
  uint16_t id = 0;
  if (entry_write(&id, ENTRY_NOTE, &f, 1) == VLOG_OK) {
    vlog_result_t r = vlog_delete(id);
    total++; refused += r == VLOG_ERR_LOCKED;
    console_printf("kc test: delete without a hold: %s\n", r == VLOG_ERR_LOCKED ? "refused" : vlog_result_name(r));
    /* 3. change it without a hold */
    static char t2[] = "kc test 2";
    entry_field_desc_t g = { FIELD_TITLE, (uint16_t)strlen(t2), t2 };
    uint16_t id2 = id;
    r = entry_update(&id2, 0, &g, 1);
    total++; refused += r == VLOG_ERR_LOCKED;
    console_printf("kc test: change without a hold: %s\n", r == VLOG_ERR_LOCKED ? "refused" : vlog_result_name(r));
    /* armed but not held: still refused */
    kconfirm_arm(KC_OP_DELETE, id);
    r = vlog_delete(id);
    total++; refused += r == VLOG_ERR_LOCKED;
    console_printf("kc test: delete armed, no hold: %s\n", r == VLOG_ERR_LOCKED ? "refused" : vlog_result_name(r));
    kconfirm_grant_dev(KC_OP_DELETE, id);
    (void)vlog_delete(id);
  } else {
    console_puts("kc test: could not add the test entry\n");
  }
  /* 4. move the clock by a day without a hold */
  uint32_t now = 0;
  if (rtc_clock_get_unix(&now, NULL)) {
    bool set = rtc_clock_set_app(now + 86400u);
    if (set) (void)rtc_clock_set_unix(now);
    total++; refused += !set;
    console_printf("kc test: clock +1 day without a hold: %s\n", set ? "SET (put back)" : "refused");
  }
  /* 5. USB update mode without a hold (returns when refused) */
  if (boot_dfu_possible()) {
    console_flush();
    boot_enter_dfu();
    total++; refused++;
    console_puts("kc test: update mode without a hold: refused\n");
  }
  console_printf("kc test: %u of %u refused%s\n", refused, total, refused == total ? "" : " - FAILED");
#else
  (void)argc;
  (void)argv;
#endif
}

void cmd_mpu(int argc, char **argv)
{
  char line[64];
  if (argc > 1 && strcmp(argv[1], "calls") == 0) {
    mpu_calls(argc > 2 && strcmp(argv[2], "reset") == 0);
    return;
  }
#if INKVAULT_DEV_COMMANDS
  if (argc > 2 && strcmp(argv[1], "test") == 0) {
    if (strcmp(argv[2], "ramexec") == 0) {
      static uint16_t ram_code[2] = { 0x4770u, 0x4770u };   /* bx lr */
      console_puts("calling code in SRAM (expect MemManage) ...\n");
      console_flush();
      void (*fn)(void) = (void (*)(void))((uintptr_t)ram_code | 1u);
      fn();
      console_puts("returned: SRAM is executable (MPU off?)\n");
      return;
    }
    if (strcmp(argv[2], "sandbox") == 0) {
      uint32_t *w = (uint32_t *)sandbox_data();
      w[0] = 40u;
      w[1] = 2u;
      console_printf("sandboxed add in its own arena: %lu (expect 42)\n", (unsigned long)sandbox_call(sbx_ok, w));
      const char *what = argc > 3 ? argv[3] : "";
      sandbox_fn_t fn = strcmp(what, "secret") == 0 ? sbx_read_secret
                      : strcmp(what, "appram") == 0 ? sbx_app_ram
                      : strcmp(what, "periph") == 0 ? sbx_peripheral : strcmp(what, "svc") == 0 ? sbx_svc : NULL;
      if (fn == NULL) return;
      console_printf("sandboxed %s access (expect a fault) ...\n", what);
      console_flush();
      (void)sandbox_call(fn, w);
      console_puts("returned: not blocked\n");
      return;
    }
    if (strcmp(argv[2], "nullwrite") == 0) {
      console_puts("writing through a NULL pointer (expect MemManage) ...\n");
      console_flush();
      volatile uintptr_t addr = 0x20u;   /* not 0: a store to NULL may be dropped; volatile: no constant */
      volatile uint32_t *p = (volatile uint32_t *)addr;
      *p = 0u;
      console_puts("returned: the write was not blocked (MPU off?)\n");
      return;
    }
    /* The main loop is unprivileged: kernel RAM, privileged peripherals and kernel calls with a
     * pointer into kernel memory must all end in the fault trap. */
    if (strcmp(argv[2], "kernelram") == 0) {
      console_printf("reading kernel RAM at %08lX (expect MemManage) ...\n", (unsigned long)mpu_kernel_ram_addr());
      console_flush();
      console_printf("returned: %08lX, not blocked\n", (unsigned long)*(volatile uint32_t *)mpu_kernel_ram_addr());
      return;
    }
    if (strcmp(argv[2], "secret") == 0) {
      console_puts("reading the kernel part of SRAM2 (expect MemManage) ...\n");
      console_flush();
      console_printf("returned: %08lX, not blocked\n", (unsigned long)*(volatile uint32_t *)(mpu_app_ram_end() + 64u));
      return;
    }
    if (strcmp(argv[2], "flashreg") == 0) {
      console_puts("reading the flash controller (expect a fault) ...\n");
      console_flush();
      console_printf("returned: %08lX, not blocked\n", (unsigned long)FLASH->SR);
      return;
    }
    /* The display belongs to the kernel (epd_ssd1680.h): its SPI and every GPIO pin are out of reach. */
    if (strcmp(argv[2], "spi") == 0) {
      console_puts("writing the display SPI (expect MemManage) ...\n");
      console_flush();
      SPI1->CR1 = SPI1->CR1;
      console_puts("returned: not blocked\n");
      return;
    }
    if (strcmp(argv[2], "gpio") == 0) {
      console_puts("setting the display's D/C pin (expect MemManage) ...\n");
      console_flush();
      GPIOC->BSRR = 1u << 6;
      console_puts("returned: not blocked\n");
      return;
    }
    if (strcmp(argv[2], "fbkernel") == 0) {
      console_puts("display refresh from a frame in kernel RAM (expect a rejected call, vector 11) ...\n");
      console_flush();
      (void)epd_set_shown((const uint8_t *)mpu_kernel_ram_addr());
      console_puts("returned: not blocked\n");
      return;
    }
    if (strcmp(argv[2], "badptr") == 0) {
      console_puts("kernel call with an output buffer in kernel RAM (expect a rejected call, vector 11) ...\n");
      console_flush();
      (void)crypto_random((void *)mpu_kernel_ram_addr(), 16u);
      console_puts("returned: the kernel wrote into its own RAM\n");
      return;
    }
    if (strcmp(argv[2], "badrange") == 0) {
      console_puts("kernel call whose buffer runs from application RAM into kernel RAM (expect vector 11) ...\n");
      console_flush();
      (void)crypto_random((void *)(mpu_app_ram_end() - 8u), 64u);
      console_puts("returned: not blocked\n");
      return;
    }
    console_puts("usage: mpu [test ramexec|nullwrite|kernelram|secret|flashreg|spi|gpio|fbkernel|badptr|badrange|"
                 "sandbox [secret|appram|periph|svc]]\n");
    return;
  }
#else
  (void)argc; (void)argv;
#endif
  console_printf("mpu      %s\n", mpu_enabled() ? "on (privileged default map for the rest)" : "OFF");
  for (uint32_t n = 0; mpu_region_str(n, line, sizeof(line)); n++) console_printf("  %s\n", line);
  console_printf("kernel   main loop %s, %lu kernel calls\n", kernel_app_started() ? "unprivileged" : "privileged",
                 (unsigned long)kernel_calls());
  console_printf("sandbox  %lu calls (link frames, PUT and smart-card data parsing)\n", (unsigned long)sandbox_calls());
}

void cmd_dfu(int argc, char **argv)
{
  boot_info_t b;
  boot_signed_t si;
  boot_get_info(&b);
  boot_signed_info(&si);
  if (si.present) {
    char kid[17];
    for (int i = 0; i < 8; i++) snprintf(kid + 2 * i, 3, "%02x", si.key_id[i]);
    console_printf("boot     InkVault bootloader %u (%s): signed update mode over USB (serial port \"InkVault update\")\n",
                   si.version, si.release ? "release: release key only" : "development: release and development keys");
    console_printf("firmware %s (git %s), %lu bytes, signed with the %s key %s%s; %s\n", si.fw_version, si.git,
                   (unsigned long)si.image_size, si.key == 0 ? "release" : si.key == 1 ? "development" : "unknown", kid,
                   si.dev_image ? ", development image" : "",
                   si.checked ? "signature checked by the bootloader at this start" : "NOT checked at this start");
  } else {
    console_puts("boot     no InkVault bootloader: started without signature check (debugger)\n");
  }
  /* bootloader self-update (link BOOT_UPDATE, bootupd.h): what is staged since this start */
  bootupd_info_t bu;
  bootupd_status_t br = bootupd_check(&bu);
  if (br == BU_OK) {
    console_printf("bootupd  staged: bootloader %lu (installed %lu), %lu bytes, %s key, image %02x%02x%02x%02x; "
                   "install from the computer (boot-update), B4 hold\n", (unsigned long)bu.version,
                   (unsigned long)bu.current, (unsigned long)bu.size, bu.key_index == 0u ? "release" : "development",
                   bu.sha8[0], bu.sha8[1], bu.sha8[2], bu.sha8[3]);
  } else {
    console_printf("bootupd  %s\n", bootupd_status_name(br));   /* the flash registers are the kernel's */
  }
  console_printf("rom      BOOT_SEL %s, BOOT0 bit %u, RDP code 0x%02X, EMPTY %u -> ST ROM DFU %s\n",
                 b.boot_sel_pin ? "pin" : "option bit", b.boot0_bit, b.rdp_level, b.empty,
                 boot_rom_possible() ? "reachable (development builds: dfu rom)" : "NOT reachable with these option bytes");
  if (argc > 1 && (strcmp(argv[1], "enter") == 0 || strcmp(argv[1], "rom") == 0)) {
#if INKVAULT_DFU_ENTRY
    bool rom = strcmp(argv[1], "rom") == 0;
#if INKVAULT_DEV_COMMANDS
    console_puts(rom ? "entering the ST ROM USB DFU bootloader (0483:df11); power cycle or 'go' to leave\n"
                     : "entering update mode: send a signed image (python3 -m inkvault_agent.link update FILE.ivfw)\n");
    console_flush();
    kconfirm_grant_dev(KC_OP_DFU, 0u);               /* the console is the owner here (development build) */
    if (rom) boot_enter_rom(); else boot_enter_dfu();
#else
    (void)rom;
    console_puts("update mode: settings -> update on the device\n");
#endif
    console_puts("update mode entry not possible\n");
#else
    console_puts("DFU entry not compiled in (INKVAULT_DFU_ENTRY = 0)\n");
#endif
  }
}

#if INKVAULT_DEV_COMMANDS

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

void cmd_press(int argc, char **argv)
{
  int b = arg_button(argc, argv, 1);
  if (!b) {
    console_puts("usage: press <1-4>\n");
    return;
  }
  emu_result(buttons_emulate_click((uint8_t)b));
}

void cmd_long(int argc, char **argv)
{
  int b = arg_button(argc, argv, 1);
  if (!b) {
    console_puts("usage: long <1-4> [hold ms]\n");
    return;
  }
  uint16_t hold = (argc > 2) ? (uint16_t)atoi(argv[2]) : 0u;
  emu_result(buttons_emulate_long((uint8_t)b, hold));
}

void cmd_double(int argc, char **argv)
{
  int b = arg_button(argc, argv, 1);
  if (!b) {
    console_puts("usage: double <1-4>\n");
    return;
  }
  emu_result(buttons_emulate_double((uint8_t)b));
}

void cmd_chord(int argc, char **argv)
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

void cmd_over(int argc, char **argv)
{
  int a = arg_button(argc, argv, 1);
  int b = arg_button(argc, argv, 2);
  if (!a || !b || a == b) {
    console_puts("usage: over <held 1-4> <pressed 1-4> [press ms]\n");
    return;
  }
  uint16_t ms = (argc > 3) ? (uint16_t)atoi(argv[3]) : 0u;
  emu_result(buttons_emulate_over((uint8_t)a, (uint8_t)b, ms));
}

void cmd_led(int argc, char **argv)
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

void cmd_icache(int argc, char **argv)
{
  if (argc > 1 && strcmp(argv[1], "off") == 0) {
    console_printf("icache stop: %s\n", kernel_icache(0) ? "ok" : "error");
  } else if (argc > 1 && strcmp(argv[1], "on") == 0) {
    console_printf("icache start: %s\n", kernel_icache(1) ? "ok" : "error");
  } else {
    console_puts("usage: icache on|off\n");
  }
}

void cmd_rng(int argc, char **argv)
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

/* A weaker auto-lock or usb lock is stored only after a B4 hold (vault_save_settings2); on a
 * development build the console is the owner and grants it. Release builds keep the stored value. */
static void settings_console_grant(uint16_t autolock_s, bool usb_lock)
{
#if INKVAULT_DEV_COMMANDS
  kconfirm_grant_dev(KC_OP_SETTINGS, kconfirm_settings_arg(autolock_s, usb_lock) | (ui_host_text() ? 1u << 17 : 0u));
#else
  (void)autolock_s;
  (void)usb_lock;
#endif
}

void cmd_ui(int argc, char **argv)
{
  const char *sub = (argc > 1) ? argv[1] : "";
  if (strcmp(sub, "geek") == 0) ui_set_geek(true);
  else if (strcmp(sub, "strict") == 0) ui_set_geek(false);
  else if (strcmp(sub, "tz") == 0 && argc > 2) {
    if (!ui_set_tz((int16_t)atoi(argv[2]))) console_puts("tz: -720..840 minutes, multiple of 15\n");
  }
  else if (strcmp(sub, "autolock") == 0 && argc > 2) {
    uint16_t want = (uint16_t)atoi(argv[2]), al = 0;
    for (uint32_t k = 0; k < SETTINGS_AUTOLOCK_COUNT; k++) {     /* as ui_set_autolock: largest step <= want */
      if (settings_autolock_s[k] <= want) al = settings_autolock_s[k];
    }
    settings_console_grant(al, ui_usb_lock());
    ui_set_autolock(want);
    kconfirm_cancel();
  }
  else if (strcmp(sub, "leds") == 0 && argc > 2) ui_set_leds(strcmp(argv[2], "off") != 0);
  else if (strcmp(sub, "sleep") == 0 && argc > 2) ui_set_sleep((uint16_t)atoi(argv[2]));
  else if (strcmp(sub, "usblock") == 0 && argc > 2) {
    bool on = strcmp(argv[2], "off") != 0;
    settings_console_grant(ui_autolock(), on);
    ui_set_usb_lock(on);
    kconfirm_cancel();
  }
  else if (strcmp(sub, "hostinfo") == 0 && argc > 2) ui_set_host_info(strcmp(argv[2], "off") != 0);
  else if (strcmp(sub, "drive") == 0) {                /* the file manager (menu > drive files) */
    if (argc > 2 && strcmp(argv[2], "open") == 0 && !ui_open_drive()) console_puts("vault is locked\n");
    char st[80];
    ui_drive_state(st, sizeof(st));
    console_printf("drive    %s\n", st);
    int n = vdrive_file_count();
    for (int i = 0; i < n; i++) {
      uint16_t id, size;
      char name[VDRIVE_NAME_MAX + 1u];
      if (vdrive_file((uint8_t)i, &id, &size, name)) console_printf("  %2d #%-3u %5u B %s\n", i + 1, id, size, name);
    }
    return;
  }
  else if (strcmp(sub, "cleantime") == 0 && argc > 2) {
    if (!ui_set_clean_time((uint16_t)atoi(argv[2]))) console_puts("ui cleantime 30|60|180|600 (minutes)\n");
  }
  else if (strcmp(sub, "hosttext") == 0 && argc > 2) {
    bool on = strcmp(argv[2], "off") != 0;
#if INKVAULT_DEV_COMMANDS
    if (on) kconfirm_grant_dev(KC_OP_SETTINGS, kconfirm_settings_arg(ui_autolock(), ui_usb_lock()) | 1u << 17);
#endif
    ui_set_host_text(on);
    kconfirm_cancel();
  }
  else if (strcmp(sub, "theme") == 0 && argc > 2 && (strcmp(argv[2], "dark") == 0 || strcmp(argv[2], "light") == 0)) {
    ui_set_dark(strcmp(argv[2], "dark") == 0);
  }
  else if (strcmp(sub, "order") == 0 && argc > 2 && (strcmp(argv[2], "az") == 0 || strcmp(argv[2], "added") == 0)) {
    ui_set_sort_az(strcmp(argv[2], "az") == 0);
  }
  else if (strcmp(sub, "qr") == 0 && argc > 2) {        /* ui qr <id> = the entry's site as a QR code */
    if (!ui_show_qr((uint16_t)atoi(argv[2]))) console_puts("locked, or the entry has no http(s) URL / too long\n");
  }
  else if (strcmp(sub, "host") == 0 && argc > 3) {     /* host status emulation: ui host <cpu> <ram> [code] */
    ui_host_status((uint8_t)atoi(argv[2]), (uint8_t)atoi(argv[3]), argc > 4 ? (uint8_t)atoi(argv[4]) : 0u);
  }
  else if (strcmp(sub, "page") == 0) {                 /* the computer's status page (HOST_PAGE) */
#if INKVAULT_DEV_COMMANDS
    bool alert = argc > 2 && strcmp(argv[2], "alert") == 0;   /* the same with a usage limit at 93 % */
    if (argc > 2 && (strcmp(argv[2], "demo") == 0 || alert)) {   /* emulation: a page as a paired computer sends it */
      static host_page_t pg;
      memset(&pg, 0, sizeof(pg));
      static const char *const lab[4] = { "cpu", "ram", "5h", "week" }, *const txt[4] = { "17%", "6.1G", "2h10", "Mon" };
      static const uint8_t pct[4] = { 17, 41, 63, 28 };
      pg.n = 4;
      for (int i = 0; i < 4; i++) {
        pg.g[i].pct = pct[i];
        snprintf(pg.g[i].label, sizeof(pg.g[i].label), "%s", lab[i]);
        snprintf(pg.g[i].text, sizeof(pg.g[i].text), "%s", txt[i]);
      }
      if (alert) {
        pg.g[2].pct = 93;
        snprintf(pg.g[2].text, sizeof(pg.g[2].text), "93%%");
      }
      pg.flags = HOST_PAGE_F_NOTE;
      snprintf(pg.note, sizeof(pg.note), "%s", argc > 3 ? argv[3]
               : "Build finished: 0 warnings. The test run is still going, 31 of 40 checks done so far.");
      ui_host_page(&pg);
    }
#endif
    bool have, note;
    uint8_t n, page, pages;
    uint32_t age;
    ui_host_page_info(&have, &n, &age, &note, &page, &pages);
    console_printf("page     %s, %u gauges, %lu ms old, note %s (page %u/%u), shown %s\n", have ? "received" : "none", n,
                   (unsigned long)age, note ? "yes" : "no", page + 1u, pages ? pages : 1u,
                   ui_host_page_active() ? "yes" : "no");
    return;
  }
  else if (strcmp(sub, "poke") == 0) {                 /* B1 on the idle screen */
    if (!ui_vix_poke()) console_puts("poke: only on the idle screen with the geek theme\n");
    char vi[112];
    ui_vix_info(vi, sizeof(vi));
    console_printf("vix      %s\n", vi);
    return;
  }
  else if (strcmp(sub, "mood") == 0) {                 /* Vix's mood on the idle screen */
    if (argc > 2 && !ui_vix_mood_force(argv[2])) {
      console_puts("mood: auto|good|old|expires|passwords|backup|weaker|pins|stranger|blocked|tamper\n");
    }
    char vi[112];
    ui_vix_info(vi, sizeof(vi));
    console_printf("vix      %s\n", vi);
    return;
  }
  else if (strcmp(sub, "scene") == 0) {                /* Vix's full-screen moments, for a demo */
    if (argc < 3 || !ui_vix_scene(argv[2])) console_puts("scene: foxfire|scared (geek theme)\n");
    return;
  }
  else if (strcmp(sub, "vix") == 0) {                  /* Vix by the time of day and the season */
    if (argc > 2) ui_vix_force(argv[2], argc > 3 ? argv[3] : NULL);
    char vi[112];
    ui_vix_info(vi, sizeof(vi));
    console_printf("vix      %s\n", vi);
    return;
  }
  else if (strcmp(sub, "peek") == 0) {                 /* Vix at the edge of the idle screen */
    if (argc > 2) {
      int k = strcmp(argv[2], "right") == 0 ? 0 : strcmp(argv[2], "left") == 0 ? 1 : strcmp(argv[2], "top") == 0 ? 2 : -1;
      if (!ui_peek_now(k)) console_puts("peek: only on the idle screen with the geek theme\n");
    }
    char pi[48];
    ui_peek_info(pi, sizeof(pi));
    console_printf("peek     %s\n", pi);
    return;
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
  else if (strcmp(sub, "update") == 0 && argc > 2 && strcmp(argv[2], "show") == 0) ui_update_show();   /* no restart */
  else if (strcmp(sub, "list") == 0) {                  /* the entry list in its on-screen order */
    if (vault_state() != VAULT_UNLOCKED) { console_puts("vault is locked\n"); return; }
    static uint16_t ids[64];
    uint16_t n = ui_vault_list(ids, 64), shown = n < 64u ? n : 64u, sel = ui_vault_list_sel();
    console_printf("ui list: %u entries, order %s, selected row %u\n", n, ui_sort_az() ? "A-Z" : "added", sel + 1u);
    for (uint16_t i = 0; i < shown; i++) {
      console_printf("  %3u %c #%-3u %s\n", i + 1u, ui_vault_list_pinned(i) ? '*' : ' ', ids[i], ui_vault_list_title(i));
    }
    if (n > shown) console_printf("  ... %u more\n", n - shown);
    return;
  }
  else if (strcmp(sub, "draw") == 0) { ui_print_draw_times(); return; }
  else if (strcmp(sub, "build") == 0) {                 /* the entry list rebuild in slices */
    uint32_t mx, last, n;
    uint16_t c;
    ui_vault_build_stats(&mx, &last, &n, &c);
    console_printf("list build: %u entries, last rebuild %lu ms in %lu slices, longest slice %lu us\n", c,
                   (unsigned long)(last / 1000u), (unsigned long)n, (unsigned long)mx);
    return;
  }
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
    console_puts("usage: ui [geek|strict | tz <minutes> | autolock <s, 0 = off> | leds on|off | sleep <s, 0 = off> | idle <s, 0 = off>|now | usblock on|off | hostinfo on|off | hosttext on|off | cleantime <min> | drive [open] | page [demo [note]] | peek [right|left|top] | order az|added | theme light|dark | update show | host <cpu> <ram> [code] | qr <id> | full rare|normal|off | lock | list | draw | refresh | open <id> | grid | anim [play [n]|hold <step>]]\n");
    return;
  }
  console_printf("ui       screen %s, mode %s, tz %+d min, autolock %u s, idle %u s, leds %s, full refresh %s, "
                 "usb lock %s, host info %s, pc text %s, list order %s, theme %s, clean time %u min\n",
                 ui_screen_name(), ui_geek() ? "geek" : "strict", ui_tz(), ui_autolock(), ui_idle_timeout(),
                 ui_leds() ? "on" : "off", settings_full_str(ui_full_refresh()), ui_usb_lock() ? "on" : "off",
                 ui_host_info() ? "on" : "off", ui_host_text() ? "on" : "off", ui_sort_az() ? "A-Z" : "added",
                 ui_dark() ? "dark" : "light", ui_clean_time());
  if (vault_state() != VAULT_NONE) {
    uint16_t al = 0;
    bool usb = false;
    settings_guard(vault_settings(), vault_settings_ext(), &al, &usb);
    console_printf("stored   autolock %u s, usb lock %s\n", (unsigned)al, usb ? "on" : "off");
  }
  if (vault_key()) {
    char st[24];
    ui_storage_str(st, sizeof(st));
    console_printf("storage  %s\n", st);
  }
  console_printf("settings word %08lX in the vault state record%s\n", (unsigned long)vault_settings(),
                 vault_state() == VAULT_NONE ? " (no vault: defaults, not stored)" : "");
}

void cmd_sleep(int argc, char **argv)
{
  uint32_t wake_s = 0;
  if (argc > 1 && argv[1][0] >= '0' && argv[1][0] <= '9') {    /* sleep <seconds>: RTC timer wakes */
    wake_s = (uint32_t)strtoul(argv[1], NULL, 10);
    if (wake_s < 2u || wake_s > 65536u) {
      console_puts("usage: sleep <2..65536 seconds>\n");
      return;
    }
  }
  if (wake_s != 0u || (argc > 1 && strcmp(argv[1], "now") == 0)) {
    if (vault_state() == VAULT_UNLOCKED) {
      console_puts("lock the vault first ('ui lock')\n");
      return;
    }
    if (wake_s != 0u) {
      console_printf("sleeping when the display is idle; the RTC wakes the device %lu s later (or BTN4)\n",
                     (unsigned long)wake_s);
      ui_sleep_now_wake(wake_s);
    } else {
      console_puts("sleeping when the display is idle; press BTN4 (or reset) to wake\n");
      ui_sleep_now();
    }
    return;
  }
  if (argc > 1) {
    console_puts("usage: sleep [now | <seconds>]\n");
    return;
  }
  console_printf("sleep    after %u s idle (0 = off), idle now %lu s, this start: %s\n",
                 ui_sleep_timeout(), (unsigned long)(power_idle_ms() / 1000u),
                 !power_woke_from_standby() ? "reset / power-on"
                 : rtc_clock_woke_by_timer() ? "wake-up from standby (RTC timer)" : "wake-up from standby");
}

void cmd_reset(int argc, char **argv)
{
  (void)argc; (void)argv;
  console_puts("resetting...\n");
  console_flush();
  kernel_reset();
}

void cmd_usb(int argc, char **argv)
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
  console_printf("link     companion port %s, frames ok %lu, bad %lu, overflow %lu, dropped %lu, "
                 "slowest %lu ms (command 0x%02X)\n",
                 usb_cdc_connected(USB_CDC_LINK) ? "open" : "closed", (unsigned long)ls.frames_ok,
                 (unsigned long)ls.frames_bad, (unsigned long)ls.overflows,
                 (unsigned long)usb_cdc_dropped(USB_CDC_LINK), (unsigned long)ls.slowest_ms, ls.slowest_cmd);
  console_printf("console  USB console port %s, dropped %lu\n", usb_cdc_connected(USB_CDC_CONSOLE) ? "open" : "closed",
                 (unsigned long)usb_cdc_dropped(USB_CDC_CONSOLE));
}

/* type <text>: the raw rest of the line; \n \t \\ escapes. */
void cmd_type(int argc, char **argv)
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

void cmd_msc(int argc, char **argv)
{
  const char *sub = (argc > 1) ? argv[1] : "";
  if (strcmp(sub, "eject") == 0) {
    vdrive_hide();
  } else if (strcmp(sub, "insert") == 0) {
    if (!vdrive_show()) console_puts("vault is locked: the drive appears only while unlocked\n");
#if INKVAULT_DEV_COMMANDS
  } else if (strcmp(sub, "files") == 0 && argc > 2) {   /* what menu > drive files does after the B4 hold */
    if (strcmp(argv[2], "on") == 0) vdrive_files_show(); else vdrive_files_hide();
  } else if (strcmp(sub, "save") == 0 || strcmp(sub, "drop") == 0) {   /* the new file, as on the device */
    if (strcmp(sub, "drop") == 0) {
      vdrive_incoming_drop();
      console_puts("dropped\n");
    } else {
      uint16_t id = 0;
      vlog_result_t r = vdrive_incoming_save(&id);
      console_printf("save: %s, entry #%u\n", vlog_result_name(r), id);
    }
    return;
  } else if (strcmp(sub, "sector") == 0 && argc > 2) {  /* a sector as the computer gets it (no vault files) */
    static uint8_t b[512];
    uint32_t us = 0, lba = (uint32_t)strtoul(argv[2], NULL, 0);
    bool ok = vdrive_read_test(lba, b, &us);
    console_printf("sector %lu: %s, %lu us, crc %08lx\n", (unsigned long)lba, ok ? "ok" : "FAILED", (unsigned long)us,
                   (unsigned long)crc32_update(0, b, sizeof(b)));
    for (int i = 0; ok && lba < 21u && i < 64; i++) console_printf("%02x%s", b[i], (i % 32) == 31 ? "\n" : " ");
    crypto_wipe(b, sizeof(b));
    return;
#endif
  } else if (argc > 1) {
    console_puts(INKVAULT_DEV_COMMANDS ? "usage: msc [eject|insert|files on|off|save|drop|sector <lba>]\n" : "usage: msc [eject|insert]\n");
    return;
  }
  msc_stats_t m;
  usb_msc_get_stats(&m);
  int nf = vdrive_file_count();
  console_printf("msc      medium %s (%s), %s, %u KB; vault files %d%s; commands %lu, read %lu blocks, errors %lu, "
                 "last op 0x%02X\n", usb_msc_present() ? "present" : "ejected", vdrive_state(),
                 usb_msc_write_protected() ? "read-only" : "writable", (unsigned)(VDRIVE_BLOCKS / 2u), nf, nf >= 0 ? "" : vault_state() == VAULT_UNLOCKED ? " (scanning)" : " (locked)", (unsigned long)m.commands,
                 (unsigned long)m.blocks_read, (unsigned long)m.errors, m.last_opcode);
  uint32_t gn, gs, gh;
  vdrive_gens(&gn, &gs, &gh);
  console_printf("msc      entries generation %lu, given to the computer %lu, last scan %lu\n", (unsigned long)gn,
                 (unsigned long)gs, (unsigned long)gh);
  uint32_t t[6];
  vdrive_reinsert_times(t);
  console_printf("msc      re-inserts %lu%s, last ejected %lu ms ago, computer saw it after %ld ms, inserted after %ld "
                 "ms; inserts %lu; no-medium polls %lu\n", (unsigned long)t[3], t[5] ? " (pending)" : "",
                 (unsigned long)t[0], (long)t[1] - 1L, (long)t[2] - 1L, (unsigned long)t[4],
                 (unsigned long)usb_msc_no_medium_answers());
  uint32_t w, rf, sl;
  vdrive_write_stats(&w, &rf, &sl);
  char nm[VDRIVE_NAME_MAX + 1];
  uint16_t sz = 0;
  bool big = false;
  bool inc = vdrive_incoming(nm, &sz, &big);
  console_printf("msc      written %lu sectors, refused %lu, held %lu of 24; new file %s%s (%u B)\n", (unsigned long)w,
                 (unsigned long)rf, (unsigned long)sl, inc ? nm : "-", inc && big ? " too big" : "", sz);
}

void cmd_kbd(int argc, char **argv)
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

#endif /* INKVAULT_DEV_COMMANDS */

/* focus [start [work [break [long]]]|pause|resume|skip|stop|open|fast on|off]: the focus timer (ui_focus.c). */
void cmd_focus(int argc, char **argv)
{
  const char *sub = argc > 1 ? argv[1] : "";
  if (strcmp(sub, "start") == 0) {
    if (argc > 2 && !ui_focus_set((unsigned)atoi(argv[2]), argc > 3 ? (unsigned)atoi(argv[3]) : 5u,
                                  argc > 4 ? (unsigned)atoi(argv[4]) : 15u)) {
      console_puts("focus: minutes 1..99, and only while no part runs\n");
      return;
    }
    ui_focus_start();
  } else if (strcmp(sub, "pause") == 0 || strcmp(sub, "resume") == 0) {
    ui_focus_pause(sub[0] == 'p');
  } else if (strcmp(sub, "skip") == 0) {
    ui_focus_skip();
  } else if (strcmp(sub, "stop") == 0) {
    ui_focus_stop();
  } else if (strcmp(sub, "open") == 0) {
    if (!ui_focus_open_menu()) console_puts("focus: open it from the unlocked menu\n");
  } else if (strcmp(sub, "fast") == 0 && argc > 2) {
    ui_focus_fast(strcmp(argv[2], "on") == 0);
  } else if (sub[0] != '\0') {
    console_puts("focus [start [work [break [long]]]|pause|resume|skip|stop|open|fast on|off]\n");
    return;
  }
  char fi[96];
  ui_focus_info(fi, sizeof(fi));
  console_printf("focus    %s\n", fi);
}
