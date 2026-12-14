/* Console commands of development builds: flash test, vault, entries, audit, TOTP,
 * password generator, backup words and identity profiles. Never in the demo build. */
#include "cycles.h"
#include "kconfirm.h"
#include "cmds.h"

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
#include "pwscan.h"
#include "pwcheck.h"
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

#if INKVAULT_DEV_COMMANDS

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

void cmd_nvm(int argc, char **argv)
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

/* `vault check`: reused, weak and old passwords, by title (the passwords stay in the kernel). */
static void vault_check(void)
{
  static pwscan_t r;
  uint32_t t0 = HAL_GetTick();
  if (!pwscan_run(&r)) {
    console_puts("vault check: vault locked\n");
    return;
  }
  console_printf("vault check: %u passwords, %u reused (%u groups), %u weak, %u old (%lu ms)\n", r.checked,
                 r.reused, r.groups, r.weak, r.old, (unsigned long)(HAL_GetTick() - t0));
  for (uint16_t i = 0; i < r.n; i++) {
    char t[40], why[48];
    uint16_t lt = 0;
    if (entry_field(r.row[i].id, FIELD_TITLE, t, sizeof(t) - 1u, &lt) != VLOG_OK) lt = 0;
    t[lt] = '\0';
    pwscan_reasons(r.row[i].flags, why, sizeof(why));
    if (r.row[i].group) {
      console_printf("  #%-3u same %c  %-24s %s\n", r.row[i].id, r.row[i].group <= 26u ? 'A' + r.row[i].group - 1 : '*',
                     t, why);
    } else {
      console_printf("  #%-3u %s    %-24s %s\n", r.row[i].id, (r.row[i].flags & PWCHECK_WEAK) ? "weak" : "old ", t, why);
    }
  }
  if (r.n == PWSCAN_ROWS) console_printf("  (%u rows shown)\n", r.n);
}

/* Development console for the vault; the real UI enters the PIN with the
 * Grid PIN screen. The console line is wiped after each command. */
void cmd_vault(int argc, char **argv)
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
  } else if (strcmp(sub, "duress") == 0 && argc > 2) {                  /* duress PIN: set or off */
    r = strcmp(argv[2], "off") == 0 ? vault_clear_duress() : vault_set_duress(argv[2]);
  } else if (strcmp(sub, "check") == 0) {
    vault_check();
    return;
  } else if (argc > 1) {
    console_puts("usage: vault [create <PIN> | unlock <PIN> | lock | pin <NEW> | duress <PIN>|off | wipe yes | check]  (PIN = 6 hex)\n");
    return;
  } else {
    did = false;
  }
  if (did) {
    console_printf("vault %s: %s (%lu ms)\n", sub, vault_result_name(r), (unsigned long)(HAL_GetTick() - t0));
  }
  console_printf("vault    %s, attempts left %u, state record seq %lu, duress PIN %s\n", vault_state_name(vault_state()),
                 vault_attempts_left(), (unsigned long)vault_state_seq(), vault_duress_on() ? "on" : "off");
  uint8_t h[4];
  if (vault_key_id(h)) {    /* computed by the kernel: the key itself is out of reach here */
    console_printf("key id   %02x%02x%02x%02x\n", h[0], h[1], h[2], h[3]);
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
    kconfirm_grant_dev(KC_OP_CHANGE, ids[k]);          /* the console is the owner here (development build) */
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
void cmd_audit(int argc, char **argv)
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

void cmd_entry(int argc, char **argv)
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
    kconfirm_grant_dev(KC_OP_CHANGE, id);
    r = entry_update(&id, 0, &fd, 1);
    console_printf("entry exp: %s\n", vlog_result_name(r));
    ui_refresh_entries();
  } else if (strcmp(sub, "pin") == 0 && argc > 3 &&
             (strcmp(argv[3], "on") == 0 || strcmp(argv[3], "off") == 0)) {   /* entry pin <id> on|off: top */
    uint16_t id = (uint16_t)atoi(argv[2]);
    uint8_t one = 1u;                         /* in RAM: the kernel refuses field data in flash */
    bool on = strcmp(argv[3], "on") == 0;
    entry_field_desc_t fd = { FIELD_PINNED, on ? 1u : 0u, on ? &one : NULL };
    uint8_t type = 0;
    if (!id || !vlog_exists(id, &type, NULL)) r = VLOG_ERR_NOT_FOUND;
    else if (type == ENTRY_KEY) { console_puts("entry pin: a key record cannot be pinned\n"); return; }
    else r = entry_update(&id, 0, &fd, 1);
    console_printf("entry pin: %s\n", vlog_result_name(r));
    ui_refresh_entries();
  } else if (strcmp(sub, "del") == 0 && argc > 2) {
    kconfirm_grant_dev(KC_OP_DELETE, (uint16_t)atoi(argv[2]));
    r = vlog_delete((uint16_t)atoi(argv[2]));
    console_printf("entry del: %s\n", vlog_result_name(r));
  } else if (strcmp(sub, "gc") == 0) {
    console_printf("gc: %s\n", vlog_result_name(vlog_gc()));
  } else if (strcmp(sub, "stress") == 0 && argc > 2) {
    entry_stress((uint32_t)atoi(argv[2]));
  } else if (strcmp(sub, "bulk") == 0 && argc > 2) {      /* test entries "bulk NNN" (list rebuild timing) */
    uint32_t t0 = HAL_GetTick(), done = 0;
    if (strcmp(argv[2], "del") == 0) {
      for (uint16_t id = vlog_next(0), nx; id != 0u; id = nx) {
        nx = vlog_next(id);
        if (entry_field(id, FIELD_TITLE, a, ENTRY_FIELD_MAX, &la) == VLOG_OK && la >= 5u && memcmp(a, "bulk ", 5) == 0) {
          kconfirm_grant_dev(KC_OP_DELETE, id);
          if (vlog_delete(id) == VLOG_OK) done++;
        }
      }
      console_printf("entry bulk del: %lu removed in %lu ms\n", (unsigned long)done, (unsigned long)(HAL_GetTick() - t0));
    } else {
      uint32_t n = (uint32_t)atoi(argv[2]);
      for (uint32_t i = 0; i < n; i++) {
        char t[12], u[16];
        snprintf(t, sizeof(t), "bulk %03lu", (unsigned long)i);
        snprintf(u, sizeof(u), "user%lu@test", (unsigned long)i);
        entry_field_desc_t f[3] = { { FIELD_TITLE, (uint16_t)strlen(t), t }, { FIELD_USER, (uint16_t)strlen(u), u },
                                    { FIELD_URL, 21u, "https://bulk.example/" } };
        uint16_t id = 0;
        r = entry_write(&id, ENTRY_PASSWORD, f, 3u);
        if (r != VLOG_OK) break;
        done++;
      }
      console_printf("entry bulk: %lu added in %lu ms (%s)\n", (unsigned long)done, (unsigned long)(HAL_GetTick() - t0),
                     vlog_result_name(r));
    }
  } else if (strcmp(sub, "txntest") == 0 && argc > 2) {
    entry_txn_test(strcmp(argv[2], "commit") == 0);
  } else if (strcmp(sub, "txncut") == 0 && argc > 2) {     /* test: the next restore stops before its commit */
    vlog_txn_test_cut(strcmp(argv[2], "on") == 0);
    console_printf("restore commit %s\n", strcmp(argv[2], "on") == 0 ? "will be cut (test)" : "normal");
  } else if (strcmp(sub, "stats") != 0) {
    console_puts("usage: entry [list | add <title> <user> <password> [url] | show <id> | type <id> [login|user|pass|code|name|address|<n>]"
                 " | actions <id> | exp <id> <unix>|+<d>|+<h>h|-<d>|off | pin <id> on|off | del <id> | stats | gc | stress <n> | bulk <n>|del | txntest stage|commit | txncut on|off]\n");
    return;
  }
  crypto_wipe(a, sizeof(a));
  print_vlog_stats();
}

/* Development console for TOTP. Codes are shown (they are one-time values);
 * the seeds never are. */
void cmd_totp(int argc, char **argv)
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
  uint32_t total = 0, fails = 0, t0 = cycles_now(), worst = 0;
  ui_gen_get_options(&o);
  memset(cnt, 0, sizeof(cnt));
  for (uint32_t i = 0; i < n; i++) {
    uint32_t c0 = cycles_now();
    if (!pwgen_generate(&o, gen_rng, pw, sizeof(pw), &len)) { fails++; continue; }
    uint32_t dc = cycles_now() - c0;
    if (dc > worst) worst = dc;
    for (size_t k = 0; k < len; k++) cnt[(uint8_t)pw[k] & 0x7Fu]++;
    total += (uint32_t)len;
  }
  crypto_wipe(pw, sizeof(pw));
  uint32_t cyc = cycles_now() - t0;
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
    uint32_t c0 = cycles_now();
    (void)wordlist_get(idx[i], w[0]);
    console_printf("word %4u  %lu cycles\n", idx[i], (unsigned long)(cycles_now() - c0));
  }
  for (uint8_t n = 1; n <= WORDLIST_MANY_MAX; n = (uint8_t)(n == 1u ? 6u : n + 4u)) {
    for (uint8_t j = 0; j < n; j++) many[j] = (uint16_t)(j * 777u);
    uint32_t c0 = cycles_now();
    (void)wordlist_get_many(many, n, w);
    console_printf("%2u words in one pass  %lu us\n", n, (unsigned long)((cycles_now() - c0) / us));
  }
  crypto_wipe(w, sizeof(w));
}

void cmd_gen(int argc, char **argv)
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

/* Backup words and transfers. The words are never printed here. */
void cmd_backup(int argc, char **argv)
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
  } else if (strcmp(sub, "testkey") == 0 && argc == 2 + BACKUP_WORDS) {
    /* development only (no secret printed): the backup key from six word numbers of the EFF list that the
     * test computer knows, so a board test can open the device's backup on the computer */
    uint16_t idx[BACKUP_WORDS];
    for (unsigned k = 0; k < BACKUP_WORDS; k++) idx[k] = (uint16_t)atoi(argv[2 + k]);
    if (!backup_setup_start(idx)) {
      console_puts("backup testkey: refused\n");
      return;
    }
    int r = 0;
    while ((r = backup_kdf_step(200u)) == 0) {
    }
    console_printf("backup testkey: %s\n", r == 1 && backup_key_store() == BACKUP_OK ? "stored" : "FAILED");
  } else if (strcmp(sub, "forget") == 0 && argc > 2 && strcmp(argv[2], "yes") == 0) {
    backup_abort();
    console_printf("backup key: %s\n", vlog_result_name(vlog_sys_delete()));
  } else if (strcmp(sub, "status") == 0) {
    console_printf("backup words: %s, %u entries, export %s, restore %s\n", backup_key_exists() ? "set" : "none",
                   backup_entry_count(), backup_export_active() ? "running" : "-",
                   backup_restore_active() ? "running" : "-");
  } else {
    console_puts("usage: backup [status | words | testkey <6 word numbers> | bench [n] | forget yes]\n");
  }
}

/* identity: profiles (title, kind, which fields are set; never values). */
void cmd_identity(int argc, char **argv)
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

#endif /* INKVAULT_DEV_COMMANDS */
