/* Companion link v4: FILL.
 *
 * The host agent (untrusted, possibly fooled by the page) sends a fill request:
 * plan kind, the page's domain, what the page looks like, the field types in
 * order. The device decides alone:
 * - an entry may only be used on the exact host of its URL (or its explicit
 *   "*.base" wildcard);
 * - a page that looks like an entry bound elsewhere, or a high risk hint, is
 *   blocked (the hint can only make the device more careful);
 * - the owner sees site, entry and fields and holds B4 (B1 refuses);
 * - only the allowed fields are typed, each once, one per FILL_FIELD, through
 *   the USB keyboard. Values never leave the device over the link and are never
 *   shown or printed.
 * The fill ends with FILL_END, a new FILL_BEGIN, lock, USB reset, B1 (STOP) or
 * 60 s without a FILL_FIELD. Nothing is typed later on its own. */
#include "link_fill.h"
#include "kconfirm.h"

#include <stdio.h>
#include <string.h>

#include "crypto.h"
#include "entries.h"
#include "fill_policy.h"
#include "link.h"
#include "link_secure.h"
#include "link_vault.h"

#ifndef INKVAULT_SECURE_LINK
#define INKVAULT_SECURE_LINK 0
#endif
#include "main.h"
#ifndef INKVAULT_AUDIT
#define INKVAULT_AUDIT 0
#endif
#ifndef INKVAULT_NEW_PASSWORD
#define INKVAULT_NEW_PASSWORD 0
#endif
#if INKVAULT_NEW_PASSWORD
#include "pwgen.h"
#endif
#if INKVAULT_AUDIT
#include "audit.h"
#else      /* host fuzz harness: no audit module, the records are dropped (log_fill below) */
enum { AUDIT_TYPED = 1, AUDIT_PARTIAL, AUDIT_NOTHING, AUDIT_REFUSED, AUDIT_BLOCKED, AUDIT_NOENTRY, AUDIT_TIMEOUT,
       AUDIT_STEP, AUDIT_MOVED };
#endif
#include "otp_entry.h"
#include "rtc_clock.h"
#include "ui.h"
#include "usb_cdc.h"
#include "usb_core.h"
#include "usb_kbd.h"
#include "vault.h"
#include "vlog.h"
#include "secret_ram.h"

#define ASK_TIMEOUT_MS   60000u
#define IDLE_TIMEOUT_MS  60000u
#define MAX_TYPES        16u
#define MAX_CAND         4u
#define TITLE_MAX        24u
#define URL_MAX          160u
#define LOOKS_MAX        40u
#define VALUE_MAX        250u     /* + Tab / Enter: fits the keyboard queue */
#define SUBMIT_INDEX     0xFFu    /* FILL_FIELD index: the submit key alone (Enter), once, at the end */
#define CHUNK            2u       /* guarded typing: characters per chunk of a secret field */
#define CONTINUE_TIMEOUT_MS 2000u /* no FILL_CONTINUE this long after a chunk finished: agent gone */

#define REASON_USER      1u
#define REASON_PHISHING  2u
#define REASON_NO_ENTRY  3u
#define REASON_TIMEOUT   4u
#define REASON_CANCELLED 5u
#define REASON_NEW_CONFIRM 6u    /* the flow grant does not cover this step */
#define REASON_SHOP_TOO_LONG 7u  /* the shop host does not fit the card screen in full */

/* Flow grant: on in the firmware (CMakeLists), off in host harnesses that do not stub its screens yet. */
#ifndef INKVAULT_FLOW_GRANT
#define INKVAULT_FLOW_GRANT 0
#endif
#define FLOW_MAX_STEPS   5u
#define FLOW_MAX_TTL_S   180u

typedef enum { F_IDLE = 0, F_ASK, F_ACTIVE, F_TYPING } fstate_t;

static struct {
  fstate_t st;
  uint8_t kind, risk, profile, n;
  uint8_t types[MAX_TYPES];
  char domain[FILL_DOMAIN_MAX + 1u];
  uint8_t dlen;
  uint16_t cand[MAX_CAND], cand_totp[MAX_CAND];
  char title[MAX_CAND][TITLE_MAX];
  char user[MAX_CAND][TITLE_MAX];      /* user name / profile kind, shown when the owner picks */
  uint8_t ncand;
  uint16_t entry, totp_entry;          /* the allowed entry */
  char entry_title[TITLE_MAX];
  uint8_t fill_id, next_id;
  uint32_t done;                       /* bit i: field i typed (or empty) */
  bool submitted;                      /* the key-only Enter was sent */
  /* guarded typing of one secret field: value + after key, typed CHUNK characters per FILL_CONTINUE */
  char val[VALUE_MAX + 2u];
  uint16_t vtotal, vchars, vpos;       /* bytes incl. the after key, value characters, bytes typed */
  int8_t vidx;                         /* field in progress (-1 none) */
  uint8_t chunk_next;                  /* number of the next chunk (0 = typed by FILL_FIELD) */
  uint32_t t_chunk;                    /* when the last chunk finished typing */
  /* flow grant: one confirmation for up to max_steps pages of the same exact host */
  bool flow;
  uint8_t max_steps, step;
  uint32_t ttl_ms, grant_t0;
  uint32_t step_mask;                  /* field indices announced for the current page */
  int8_t typing;
  uint32_t t0;
  bool poll_owner, poll_pending;
  uint8_t out_status;
  uint8_t out[3u + TITLE_MAX + 2u];
  uint8_t out_len;
  bool was_configured;
} f SECRET_RAM_APP;

static bool unlocked(void) { return vault_key() != NULL; }

#if INKVAULT_NEW_PASSWORD
/* After a change-password fill typed the new password, the owner says whether the site took it.
 * The generated password is stored in the entry (FIELD_PW_NEW) BEFORE it is typed, so nothing is lost
 * if the device locks or resets before the answer; a later change-password fill types it again. */
static struct {
  bool active;
  uint16_t entry;
  char title[TITLE_MAX];
  char domain[FILL_DOMAIN_MAX + 1u];
} np SECRET_RAM_APP;

static bool np_rng(void *buf, size_t len) { return crypto_random(buf, len); }

/* Weak no-op so a host harness without this UI call still links; ui_link.c has the real one. */
__attribute__((weak)) void ui_link_fill_change(uint8_t change) { (void)change; }

static bool newpw_prepare(void)
{
  char pw[VALUE_MAX + 1u];
  uint16_t l = 0;
  bool ok;
  if (entry_field(f.entry, FIELD_PW_NEW, pw, sizeof(pw) - 1u, &l) == VLOG_OK && l > 0u) {
    ok = true;                                        /* not confirmed last time: type the same one */
  } else {
    pwgen_opts_t o;
    ui_gen_get_options(&o);
    if (o.mode != PWGEN_CHARS || o.length < 16u) pwgen_defaults(&o);   /* sites want characters, >= 16 */
    size_t n = 0;
    ok = pwgen_generate(&o, np_rng, pw, sizeof(pw), &n) && n > 0u && n <= VALUE_MAX;
    if (ok) {
      entry_field_desc_t d = { FIELD_PW_NEW, (uint16_t)n, pw };
      uint16_t id = f.entry;
      ok = entry_update(&id, 0, &d, 1) == VLOG_OK;
    }
  }
  crypto_wipe(pw, sizeof(pw));
  return ok;
}

static void newpw_finish(bool save)
{
  char nw[VALUE_MAX + 1u], old[VALUE_MAX + 1u];
  uint16_t nl = 0, ol = 0;
  entry_field_desc_t d[3];
  uint32_t n = 0;
  bool have = entry_field(np.entry, FIELD_PW_NEW, nw, sizeof(nw), &nl) == VLOG_OK && nl > 0u;
  if (save && have) {
    if (entry_field(np.entry, FIELD_PASSWORD, old, sizeof(old), &ol) != VLOG_OK) ol = 0;
    d[n++] = (entry_field_desc_t){ FIELD_PASSWORD, nl, nw };
    if (ol) d[n++] = (entry_field_desc_t){ FIELD_PW_OLD, ol, old };
  }
  d[n++] = (entry_field_desc_t){ FIELD_PW_NEW, 0, NULL };
  uint16_t id = np.entry;
  bool ok = (!save || have) && entry_update(&id, 0, d, n) == VLOG_OK;
  crypto_wipe(nw, sizeof(nw));
  crypto_wipe(old, sizeof(old));
#if INKVAULT_AUDIT
  audit_add(save && ok ? AUDIT_PW_SAVED : AUDIT_PW_KEPT, 0, FILL_KIND_CHANGE, np.domain, np.title, NULL, 0, 0, 0,
            save ? (ok ? "site accepted it" : "saving failed") : "site did not take it");
#endif
  ui_link_newpw_close(save ? (ok ? "password saved" : "saving FAILED") : "old one kept", np.title);
  np.active = false;
}

static void newpw_poll(void)
{
  int a = ui_link_newpw_answer();
  if (a == 0) return;
  if (a == -2 || !unlocked()) {
    np.active = false;          /* locked / screen gone: nothing decided, FIELD_PW_NEW stays in the entry */
    return;
  }
  newpw_finish(a > 0);
}
#endif

/* Days until the entry expires for FILL_OK (i16; 0x7FFF = no date or the clock is not valid).
 * Tag 13 = FIELD_EXPIRES (u32 LE unix); same rounding as entry_expiry_days() (entries.c). */
#define LINK_TAG_EXPIRES   13u
#define LINK_EXP_NONE      0x7FFF
static int32_t expiry_days_of(uint16_t id)
{
  uint8_t b[4];
  uint16_t l = 0, ms;
  uint32_t now;
  if (id == 0u || entry_field(id, (entry_field_t)LINK_TAG_EXPIRES, b, sizeof(b), &l) != VLOG_OK || l != 4u ||
      !rtc_clock_get_unix(&now, &ms)) {
    return LINK_EXP_NONE;
  }
  uint32_t t = (uint32_t)b[0] | (uint32_t)b[1] << 8 | (uint32_t)b[2] << 16 | (uint32_t)b[3] << 24;
  int32_t d = (t > now) ? (int32_t)((t - now + 86399u) / 86400u) : -1 - (int32_t)((now - t) / 86400u);
  if (d >= LINK_EXP_NONE) d = LINK_EXP_NONE - 1;
  if (d < -32768) d = -32768;
  return d;
}

static void outcome(uint8_t status, const uint8_t *data, uint8_t len)
{
  f.out_status = status;
  f.out_len = len;
  if (len) memcpy(f.out, data, len);
  f.poll_pending = false;
}

static uint8_t answer(uint8_t status, const uint8_t *data, uint8_t len, uint8_t *out, uint16_t *olen)
{
  if (len) memcpy(out, data, len);
  *olen = len;
  return status;
}

/* Host of the entry's URL into host (max >= FILL_HOST_MAX + 1). A host longer
 * than a plan domain can be (or a URL that does not fit) never matches: a
 * truncated host could otherwise equal an attacker's domain. */
/* Host of the entry's URL; with title != NULL also its title (NUL-terminated), from the same decryption. */
static uint16_t entry_host_title(uint16_t id, char *host, size_t max, char *title, size_t tmax)
{
  char url[URL_MAX], full[URL_MAX];
  host[0] = '\0';
  entry_want_t w[2] = { { FIELD_URL, url, sizeof(url) - 1u, 0, false }, { FIELD_TITLE, title, (uint16_t)(tmax - 1u), 0, true } };   /* cut, as entry_summary() */
  if (title) title[0] = '\0';
  if (entry_fields(id, w, title ? 2u : 1u) != VLOG_OK) return 0;
  if (title) title[w[1].len] = '\0';
  uint16_t l = w[0].len;
  if (l == 0u) return 0;
  size_t n = fill_host_of_url(url, l, full, sizeof(full));
  if (n == 0u || n > FILL_DOMAIN_MAX || n + 1u > max) return 0;
  memcpy(host, full, n + 1u);
  return (uint16_t)n;
}

static uint16_t entry_host(uint16_t id, char *host, size_t max)
{
  return entry_host_title(id, host, max, NULL, 0);
}

static void entry_title_of(uint16_t id, char *out, size_t max)
{
  uint32_t tags;
  uint16_t n = 0;
  if (entry_summary(id, &tags, out, (uint16_t)(max - 1u), &n) != VLOG_OK) n = 0;
  out[n] = '\0';
}

/* The entry may fill on the plan's domain: exact host, or its explicit
 * "*.base" wildcard (the registrable-domain rule only warns). */
#define SITE_IDS 512u
static uint8_t site_bits[SITE_IDS / 8u];   /* site_of() per entry id, filled by scan_sites() */
static bool site_bits_ok;                   /* only while one FILL_BEGIN runs */

static bool site_of(uint16_t id)
{
  if (site_bits_ok && id < SITE_IDS) return (site_bits[id / 8u] >> (id % 8u)) & 1u;
  char host[FILL_HOST_MAX + 1u];
  uint16_t hl = entry_host(id, host, sizeof(host));
  return hl && fill_host_match(host, hl, f.domain, f.dlen);
}

/* A TOTP entry (type 2) bound to the same site, 0 if none. */
static uint16_t totp_entry_for_site(void)
{
  for (uint16_t id = vlog_next(0); id != 0u; id = vlog_next(id)) {
    uint8_t type = 0;
    if (vlog_exists(id, &type, NULL) && type == ENTRY_TOTP && site_of(id) && otp_entry_has_totp(id, NULL)) return id;
  }
  return 0;
}

/* Payment card (entries.h ENTRY_CARD / FIELD_CARD_*; numeric here for the fuzz stubs) */
#define LINK_ENTRY_CARD      6u
#define LINK_TAG_CARD_HOLDER 44u
#define LINK_TAG_CARD_NUMBER 45u
#define LINK_TAG_CARD_EXPIRY 46u

/* Weak fallback for builds without the UI (fuzz harness); ui_link.c has the real one. */
__attribute__((weak)) void ui_link_fill_card(bool card) { (void)card; }

static void add_cand(uint16_t id, uint16_t totp)
{
  if (f.ncand >= MAX_CAND) return;
  f.cand[f.ncand] = id;
  f.cand_totp[f.ncand] = totp;
  entry_title_of(id, f.title[f.ncand], TITLE_MAX);
  uint8_t type = 0, kind = 0;
  uint16_t l = 0;
  f.user[f.ncand][0] = '\0';
  if (vlog_exists(id, &type, NULL) && type == LINK_ENTRY_CARD) {
    char num[20];                                          /* only "•••• 1234" ever leaves here */
    if (entry_field(id, (entry_field_t)LINK_TAG_CARD_NUMBER, num, sizeof(num), &l) == VLOG_OK && l >= 4u) {
      snprintf(f.user[f.ncand], TITLE_MAX, "\x01\x01\x01\x01 %.4s", &num[l - 4u]);
    }
    crypto_wipe(num, sizeof(num));
  } else if (type == ENTRY_IDENTITY) {
    (void)entry_field(id, FIELD_ID_PROFILE, &kind, 1, &l);
    snprintf(f.user[f.ncand], TITLE_MAX, "%s", kind == 2u ? "work" : "personal");
  } else if (entry_field(id, FIELD_USER, f.user[f.ncand], TITLE_MAX - 1u, &l) == VLOG_OK) {
    f.user[f.ncand][l] = '\0';
  }
  f.ncand++;
}

static void find_candidates(void)
{
  bool need_totp = false;
  for (uint8_t i = 0; i < f.n; i++) need_totp |= f.types[i] == FILL_T_TOTP;
  f.ncand = 0;
  for (uint16_t id = vlog_next(0); id != 0u; id = vlog_next(id)) {
    uint8_t type = 0;
    if (!vlog_exists(id, &type, NULL) || type != ENTRY_PASSWORD || !site_of(id)) continue;
    uint16_t totp = 0;
    if (need_totp) {
      totp = otp_entry_has_totp(id, NULL) ? id : totp_entry_for_site();
      if (!totp) continue;
    }
    add_cand(id, totp);
  }
  if (f.ncand == 0u && f.kind == FILL_KIND_TOTP) {
    uint16_t t = totp_entry_for_site();
    if (t) add_cand(t, t);
  }
}

/* identity_form: profiles of the requested kind (or all with profile 0). */
static void find_profiles(void)
{
  f.ncand = 0;
  for (uint16_t id = vlog_next(0); id != 0u; id = vlog_next(id)) {
    uint8_t type = 0, kind = 0;
    uint16_t l = 0;
    if (!vlog_exists(id, &type, NULL) || type != ENTRY_IDENTITY) continue;
    if (entry_field(id, FIELD_ID_PROFILE, &kind, 1, &l) != VLOG_OK) continue;
    if (f.profile != 0u && (l != 1u || kind != f.profile)) continue;
    add_cand(id, 0);
  }
}

/* card_form: every payment card; cards are not bound to a site, the owner confirms each use. */
static void find_cards(void)
{
  f.ncand = 0;
  for (uint16_t id = vlog_next(0); id != 0u; id = vlog_next(id)) {
    uint8_t type = 0;
    if (vlog_exists(id, &type, NULL) && type == LINK_ENTRY_CARD) add_cand(id, 0);
  }
}

/* Title of an entry bound to another site (other registrable domain) that
 * the page claims to be. */
static bool lookalike(const char *looks, uint8_t ll, char *title, size_t max)
{
  if (ll == 0u) return false;
  for (uint16_t id = vlog_next(0); id != 0u; id = vlog_next(id)) {
    char host[FILL_HOST_MAX + 1u];
    uint16_t hl = entry_host(id, host, sizeof(host));
    if (hl == 0u || fill_same_site(host, hl, f.domain, f.dlen)) continue;
    entry_title_of(id, title, max);
    if (fill_lookalike(looks, ll, title, strlen(title))) return true;
  }
  title[0] = '\0';
  return false;
}

/* lookalike() and site_of() for every entry with one decryption each (instead of up to three):
 * fills site_bits for the find_*() that follow in the same FILL_BEGIN. */
static bool scan_sites(const char *looks, uint8_t ll, char *title, size_t max)
{
  bool found = false;
  title[0] = '\0';
  if (ll == 0u) return false;                 /* nothing to compare: find_*() read the entries themselves */
  memset(site_bits, 0, sizeof(site_bits));
  for (uint16_t id = vlog_next(0); id != 0u; id = vlog_next(id)) {
    char host[FILL_HOST_MAX + 1u], t[TITLE_MAX];
    uint16_t hl = entry_host_title(id, host, sizeof(host), t, sizeof(t));
    if (hl == 0u) continue;
    if (id < SITE_IDS && fill_host_match(host, hl, f.domain, f.dlen)) site_bits[id / 8u] |= (uint8_t)(1u << (id % 8u));
    if (!found && ll != 0u && !fill_same_site(host, hl, f.domain, f.dlen) && fill_lookalike(looks, ll, t, strlen(t))) {
      snprintf(title, max, "%s", t);
      found = true;
    }
  }
  site_bits_ok = true;
  return found;
}



/* One audit record for the current request (no secrets: domain, entry title, field types). */
static void log_fill(uint8_t result, uint8_t reason, const char *domain, const char *title, uint16_t done,
                     const char *note)
{
#if INKVAULT_AUDIT
  audit_add(result, reason, f.kind, domain, title, f.types, f.n, done, f.step, note);
#else
  (void)result; (void)reason; (void)domain; (void)title; (void)done; (void)note;
#endif
}

static uint8_t refuse(uint8_t reason, uint8_t *out, uint16_t *olen)
{
  f.poll_owner = false;
  uint8_t r = reason;
  return answer(LINK_ERR_DENIED, &r, 1, out, olen);
}

static uint8_t count_fields(void)
{
  uint8_t c = 0;
  for (uint8_t i = 0; i < f.n; i++) c += f.types[i] != FILL_T_OTHER;
  return c;
}

static uint8_t count_done(void)
{
  uint8_t c = 0;
  for (uint8_t i = 0; i < f.n; i++) c += (f.types[i] != FILL_T_OTHER && (f.done & (1uL << i))) ? 1u : 0u;
  return c;
}

static void wipe_state(void)
{
  bool conf = f.was_configured;
  uint8_t next = f.next_id;
  bool owner = f.poll_owner, pending = f.poll_pending;
  uint8_t st = f.out_status, ol = f.out_len;
  uint8_t o[sizeof(f.out)];
  memcpy(o, f.out, sizeof(o));
  crypto_wipe(&f, sizeof(f));
  f.was_configured = conf;
  f.next_id = next;
  f.poll_owner = owner;
  f.poll_pending = pending;
  f.out_status = st;
  f.out_len = ol;
  memcpy(f.out, o, sizeof(o));
  f.st = F_IDLE;
  f.typing = -1;
  f.vidx = -1;
}


/* End an allowed fill: the screen says what was typed and what was not. */
static void end_fill(const char *why)
{
  if (f.st == F_TYPING) {
    usb_kbd_abort();
    if (f.poll_pending) outcome(LINK_ERR_NO_FILL, NULL, 0);
  }
#if INKVAULT_NEW_PASSWORD
  bool np_typed = false;
  for (uint8_t i = 0; i < f.n; i++) np_typed |= f.types[i] == FILL_T_NEW_PW && (f.done & (1uL << i));
  if (f.kind == FILL_KIND_CHANGE && np_typed && unlocked()) {
    np.active = true;
    np.entry = f.entry;
    snprintf(np.title, sizeof(np.title), "%s", f.entry_title);
    snprintf(np.domain, sizeof(np.domain), "%s", f.domain);
  }
#endif
  uint8_t nd = count_done();
  log_fill(nd == count_fields() ? AUDIT_TYPED : nd ? AUDIT_PARTIAL : AUDIT_NOTHING, 0, f.domain, f.entry_title,
           (uint16_t)f.done, why);
  /* stopped inside a guarded field: counts only, never content */
  uint16_t typed = (f.vidx >= 0) ? (f.vpos > f.vchars ? f.vchars : f.vpos) : 0u;
  ui_link_fill_done(why, f.done, f.vidx, typed, f.vidx >= 0 ? f.vchars : 0u);
  wipe_state();
#if INKVAULT_NEW_PASSWORD
  if (np.active && ui_link_newpw(np.domain, np.title)) kconfirm_arm(KC_OP_CHANGE, np.entry);   /* save = hold B4 */
#endif
}

/* A request still waiting for the owner is refused. */
static void refuse_waiting(uint8_t reason, const char *m1, const char *m2)
{
  uint8_t r = reason;
  log_fill(reason == REASON_TIMEOUT ? AUDIT_TIMEOUT : AUDIT_REFUSED, reason, f.domain, "", 0, m2);
  outcome(LINK_ERR_DENIED, &r, 1);
  ui_link_done(m1, m2, false);
  wipe_state();
}

/* ------------------------------------------------------------------ */

static uint8_t begin(const uint8_t *p, uint16_t len, uint8_t *out, uint16_t *olen);

static uint8_t cmd_begin(const uint8_t *p, uint16_t len, uint8_t *out, uint16_t *olen)
{
  uint8_t r = begin(p, len, out, olen);
  site_bits_ok = false;                       /* the entries may change before the next request */
  return r;
}

static uint8_t begin(const uint8_t *p, uint16_t len, uint8_t *out, uint16_t *olen)
{
  if (!unlocked()) return LINK_ERR_LOCKED;
  if (len < 6u) return LINK_ERR_LENGTH;
  uint8_t kind = p[0], risk = p[1], profile = p[2], dl = p[3];
  uint16_t i = 4;
  if (i + dl + 1u > len) return LINK_ERR_LENGTH;
  const char *dom = (const char *)&p[i];
  i = (uint16_t)(i + dl);
  uint8_t bl = p[i++];
  if (i + bl + 1u > len) return LINK_ERR_LENGTH;
  const char *looks = (const char *)&p[i];
  i = (uint16_t)(i + bl);
  uint8_t n = p[i++];
  if (i + n != len && i + n + 3u != len) return LINK_ERR_LENGTH;
  /* optional flow bytes (flow grant): flags (bit 0 = flow grant), max_steps 1..5, ttl_s 1..180 */
  bool flow = false;
  uint8_t max_steps = 0, ttl_s = 0;
  if (i + n + 3u == len && (p[i + n] & 1u)) {
#if !INKVAULT_FLOW_GRANT
    return LINK_ERR_VALUE;                                  /* built without the flow grant */
#endif
    flow = true;
    max_steps = p[i + n + 1u];
    ttl_s = p[i + n + 2u];
    if (max_steps < 1u || max_steps > FLOW_MAX_STEPS || ttl_s < 1u || ttl_s > FLOW_MAX_TTL_S ||
        (kind != FILL_KIND_LOGIN && kind != FILL_KIND_TOTP)) {
      return LINK_ERR_VALUE;
    }
  }
  if (kind < FILL_KIND_LOGIN || kind > FILL_KIND_CARD || risk > 2u || profile > 2u || n < 1u ||
      n > MAX_TYPES || bl > LOOKS_MAX || !fill_domain_ok(dom, dl)) {
    return LINK_ERR_VALUE;
  }
  bool any = false;
  for (uint8_t k = 0; k < n; k++) {
    uint8_t t = p[i + k];
    if (!fill_type_allowed(kind, t) || (t == FILL_T_NEW_PW && !INKVAULT_NEW_PASSWORD)) return LINK_ERR_VALUE;
    any |= t != FILL_T_OTHER;
  }
  if (!any) return LINK_ERR_VALUE;
  if (f.st == F_ASK || link_vault_waiting()) return LINK_ERR_BUSY;
  if (f.st != F_IDLE) end_fill("a new request came");
#if INKVAULT_NEW_PASSWORD
  if (np.active) return LINK_ERR_BUSY;               /* the owner still answers about the new password */
#endif

  link_fill_release_poll();
  f.flow = flow;
  f.max_steps = max_steps;
  f.ttl_ms = (uint32_t)ttl_s * 1000u;
  f.kind = kind;
  f.risk = risk;
  f.profile = profile;
  f.n = n;
  memcpy(f.types, &p[i], n);
  memcpy(f.domain, dom, dl);
  f.domain[dl] = '\0';
  f.dlen = dl;

  char title[TITLE_MAX];
  if (risk == 2u || (scan_sites(looks, bl, title, sizeof(title)) && (find_candidates(), f.ncand == 0u))) {
    if (risk == 2u && !lookalike(looks, bl, title, sizeof(title))) {
      snprintf(title, sizeof(title), "%.*s", bl > 21u ? 21 : (int)bl, looks);
    }
    (void)ui_link_blocked(title, f.domain);
    log_fill(AUDIT_BLOCKED, REASON_PHISHING, f.domain, title, 0, risk == 2u ? "high risk" : "looks like another site");
    wipe_state();
    return refuse(REASON_PHISHING, out, olen);
  }
  bool card = kind == FILL_KIND_CARD;
  bool form = kind == FILL_KIND_IDENTITY || card;
  if (card) {
    /* a shop is a host name, never an app id or an IP literal (https is the computer's
     * check: the device never sees the scheme); at most one card-number field per plan */
    bool digits_only = true;
    uint8_t nnum = 0;
    for (uint8_t k = 0; k < f.dlen; k++) digits_only &= (f.domain[k] >= '0' && f.domain[k] <= '9') || f.domain[k] == '.';
    for (uint8_t k = 0; k < f.n; k++) nnum += f.types[k] == FILL_T_CC_NUMBER;
    if (digits_only || memcmp(f.domain, "app:", f.dlen < 4u ? f.dlen : 4u) == 0 || nnum > 1u) {
      wipe_state();
      return LINK_ERR_VALUE;
    }
  }
  if (card) {                                  /* the owner must read the whole shop host */
    char wl[4][FILL_WRAP_MAX];
    if (fill_wrap_domain(f.domain, f.dlen, 15, wl, 2) == 0 && fill_wrap_domain(f.domain, f.dlen, 20, wl, 4) == 0) {
      ui_link_done("card refused", "shop name too long", false);
      log_fill(AUDIT_REFUSED, REASON_SHOP_TOO_LONG, f.domain, "", 0, "cannot show the shop");
      wipe_state();
      return refuse(REASON_SHOP_TOO_LONG, out, olen);
    }
  }
  ui_link_fill_card(card);
  if (card) find_cards(); else if (form) find_profiles(); else find_candidates();
  if (f.ncand == 0u) {
    (void)ui_link_no_entry(f.domain, form);
    log_fill(AUDIT_NOENTRY, REASON_NO_ENTRY, f.domain, "", 0,
             card ? "no card" : form ? "no profile" : "no entry for this site");
    wipe_state();
    return refuse(REASON_NO_ENTRY, out, olen);
  }
  const char *titles[MAX_CAND], *users[MAX_CAND];
  for (uint8_t k = 0; k < f.ncand; k++) {
    titles[k] = f.title[k];
    users[k] = f.user[k];
  }
#if INKVAULT_SECURE_LINK
  const char *link = link_secure_paired() ? "SECURE" : "PLAIN";
#else
  const char *link = "PLAIN";
#endif
#if INKVAULT_FLOW_GRANT
  ui_link_flow(f.flow ? f.max_steps : 0u, (uint8_t)(f.ttl_ms / 1000u));
#endif
#if INKVAULT_NEW_PASSWORD
  {
    uint8_t change = 0;
    if (kind == FILL_KIND_CHANGE) {
      change = 1;
      for (uint8_t k = 0; k < f.ncand; k++) {             /* say it when the pending one is reused */
        uint32_t tags = 0;
        char t1[1];
        uint16_t tl = 0;
        if (entry_summary(f.cand[k], &tags, t1, 0, &tl) == VLOG_OK && (tags & (1uL << FIELD_PW_NEW))) change = 2;
      }
    }
    ui_link_fill_change(change);
  }
#endif
  if (!ui_link_fill_ask(form, f.domain, titles, users, f.ncand, f.types, f.n, link)) {
    wipe_state();
    return LINK_ERR_BUSY;
  }
  f.st = F_ASK;
  f.t0 = HAL_GetTick();
  f.poll_owner = true;
  f.poll_pending = true;
  *olen = 0;
  return LINK_PENDING;
}

/* Identity tag of a wire field type in an identity_form plan. */
static uint8_t identity_tag(uint8_t type)
{
  if (type == FILL_T_EMAIL) return FIELD_ID_EMAIL;
  if (type >= FILL_T_ID_FIRST && type <= FILL_T_ID_FIRST + 7u) return (uint8_t)(FIELD_ID_GIVEN + (type - FILL_T_ID_FIRST));
  if (type == FILL_T_ID_FIRST + 8u) return FIELD_ID_BIRTH;
  if (type == FILL_T_ID_LAST) return FIELD_ID_NUMBER;
  return 0;
}

/* The value of one field into buf (never logged). false = device error. */
static bool field_value(uint8_t type, char *buf, uint16_t max, uint16_t *len)
{
  *len = 0;
  if (f.kind == FILL_KIND_CARD) {                          /* payment card */
    char e[8];
    uint16_t el = 0;
    switch (type) {
      case FILL_T_CC_NAME:   return entry_field(f.entry, (entry_field_t)LINK_TAG_CARD_HOLDER, buf, max, len) == VLOG_OK;
      case FILL_T_CC_NUMBER: return entry_field(f.entry, (entry_field_t)LINK_TAG_CARD_NUMBER, buf, max, len) == VLOG_OK;
      case FILL_T_CC_EXP:
      case FILL_T_CC_EXP_MONTH:
      case FILL_T_CC_EXP_YEAR:
      case FILL_T_CC_EXP_YEAR4:
        if (entry_field(f.entry, (entry_field_t)LINK_TAG_CARD_EXPIRY, e, sizeof(e), &el) != VLOG_OK) return false;
        if (el != 5u || max < 6u) return true;                /* nothing to type */
        if (type == FILL_T_CC_EXP) { memcpy(buf, e, 5); *len = 5; }
        else if (type == FILL_T_CC_EXP_MONTH) { memcpy(buf, e, 2); *len = 2; }
        else if (type == FILL_T_CC_EXP_YEAR) { memcpy(buf, &e[3], 2); *len = 2; }
        else { buf[0] = '2'; buf[1] = '0'; memcpy(&buf[2], &e[3], 2); *len = 4; }
        return true;
      default:
        return true;
    }
  }
  if (f.kind == FILL_KIND_IDENTITY) {
    uint8_t tag = identity_tag(type);
    if (!tag || entry_field(f.entry, (entry_field_t)tag, buf, max, len) != VLOG_OK) return false;
    if (tag == FIELD_ID_FULL && *len == 0u) {                /* derived: given + " " + family */
      uint16_t g = 0, fl = 0;
      if (entry_field(f.entry, FIELD_ID_GIVEN, buf, max, &g) != VLOG_OK) return false;
      if (g && g + 1u < max) buf[g++] = ' ';
      if (g < max && entry_field(f.entry, FIELD_ID_FAMILY, buf + g, (uint16_t)(max - g), &fl) != VLOG_OK) return false;
      *len = (uint16_t)(g + fl);
      while (*len && buf[*len - 1u] == ' ') (*len)--;
    }
    return true;
  }
  switch (type) {
    case FILL_T_USERNAME:
    case FILL_T_EMAIL:
      return entry_field(f.entry, FIELD_USER, buf, max, len) == VLOG_OK;
    case FILL_T_PASSWORD:
    case FILL_T_CURRENT_PW:
      return entry_field(f.entry, FIELD_PASSWORD, buf, max, len) == VLOG_OK;
#if INKVAULT_NEW_PASSWORD
    case FILL_T_NEW_PW:
      return entry_field(f.entry, FIELD_PW_NEW, buf, max, len) == VLOG_OK;
#endif
    case FILL_T_TOTP: {
      uint32_t t, code;
      uint16_t ms;
      otp_entry_info_t inf;
      if (!f.totp_entry || !rtc_clock_get_unix(&t, &ms)) return true;   /* nothing to type */
      if (!otp_entry_code(f.totp_entry, t, &code, &inf)) return false;
      int n = snprintf(buf, max, "%0*lu", (int)inf.digits, (unsigned long)code);
      code = 0;
      *len = (n > 0 && (uint16_t)n < max) ? (uint16_t)n : 0u;
      return true;
    }
    default:
      return true;
  }
}

static uint8_t type_chunk(bool guarded, uint16_t *olen);

static uint8_t cmd_field(const uint8_t *p, uint16_t len, uint8_t *out, uint16_t *olen)
{
  if (len != 3u) return LINK_ERR_LENGTH;
  if (!unlocked()) return LINK_ERR_LOCKED;                  /* also a submit: nothing is typed after a lock */
  if ((f.st != F_ACTIVE && f.st != F_TYPING) || p[0] != f.fill_id) return LINK_ERR_NO_FILL;
  if (f.st == F_TYPING) return LINK_ERR_BUSY;
  uint8_t idx = p[1], after = p[2];
  if (f.kind == FILL_KIND_CARD && after != 0u) return LINK_ERR_VALUE;   /* card: no Tab / Enter, never "Pay" */
  if (idx == SUBMIT_INDEX) {
    /* key-only submit: the agent typed the last value with after = none, checked the focus,
     * and now asks for Enter. Only once, only after every field of the fill was done. */
    uint32_t all = 0;
    for (uint8_t i = 0; i < f.n; i++) if (f.types[i] != FILL_T_OTHER) all |= 1uL << i;
    if (f.flow) all = f.step_mask;                          /* flow: once per step, after that step's fields */
    if (after != 2u || f.submitted || all == 0u || (f.done & all) != all) return LINK_ERR_VALUE;
    if (!usb_is_configured()) return LINK_ERR_DEVICE;
    link_fill_release_poll();
    if (usb_kbd_type("\n", 1) != 1u) {
      usb_kbd_abort();
      return LINK_ERR_DEVICE;
    }
    f.submitted = true;
    f.t0 = HAL_GetTick();
    f.st = F_TYPING;
    f.typing = -2;                                          /* the submit key, not a field */
    f.poll_owner = true;
    f.poll_pending = true;
    *olen = 0;
    return LINK_PENDING;
  }
  if (idx >= f.n || f.types[idx] == FILL_T_OTHER || (f.done & (1uL << idx)) || after > 2u || f.vidx >= 0 ||
      (f.flow && !(f.step_mask & (1uL << idx)))) {
    return LINK_ERR_VALUE;                                  /* (a guarded field must finish first; flow: this page only) */
  }
  if (!usb_is_configured()) return LINK_ERR_DEVICE;

  link_fill_release_poll();
  uint16_t l = 0;
  if (!field_value(f.types[idx], f.val, VALUE_MAX + 1u, &l) || l > VALUE_MAX) {
    crypto_wipe(f.val, sizeof(f.val));
    return LINK_ERR_DEVICE;
  }
  for (uint16_t k = 0; k < l; k++) {                        /* never a control key from a value */
    if ((uint8_t)f.val[k] < 0x20u || (uint8_t)f.val[k] == 0x7Fu) {
      crypto_wipe(f.val, sizeof(f.val));
      return LINK_ERR_VALUE;
    }
  }
  f.t0 = HAL_GetTick();
  if (l == 0u) {                                            /* empty on the device: nothing typed */
    f.done |= 1uL << idx;
    uint8_t z[2] = { 0, 0 };
    ui_link_fill(f.domain, f.entry_title, f.types, f.n, f.done, -1);
    outcome(LINK_OK, z, 2);
    f.poll_owner = true;
    return answer(LINK_OK, z, 2, out, olen);
  }
  f.vchars = l;
  if (after) f.val[l++] = after == 1u ? '\t' : '\n';
  f.vtotal = l;
  f.vpos = 0;
  f.vidx = (int8_t)idx;
  f.chunk_next = 0;
  return type_chunk(fill_type_secret(f.types[idx]), olen);
}

/* Queue the next piece of the field in progress: a CHUNK of a secret value (the
 * after key goes with the last chunk) or a whole non-secret value. */
static uint8_t type_chunk(bool guarded, uint16_t *olen)
{
  uint16_t left_chars = (f.vpos < f.vchars) ? (uint16_t)(f.vchars - f.vpos) : (uint16_t)0u;
  uint16_t n = (uint16_t)(f.vtotal - f.vpos);
  if (guarded && left_chars > CHUNK) n = CHUNK;
  size_t q = usb_kbd_type(f.val + f.vpos, n);
  if (q != n) {
    usb_kbd_abort();
    return LINK_ERR_DEVICE;
  }
  f.vpos = (uint16_t)(f.vpos + n);
  f.chunk_next++;
  f.st = F_TYPING;
  f.typing = f.vidx;
  f.poll_owner = true;
  f.poll_pending = true;
  ui_link_fill(f.domain, f.entry_title, f.types, f.n, f.done, f.typing);
  *olen = 0;
  return LINK_PENDING;
}

/* FILL_CONTINUE fill_id, index, chunk: type chunk `chunk` of the guarded field.
 * A repeat of a typed chunk answers OK without typing; skipping ahead is 5. */
static uint8_t cmd_continue(const uint8_t *p, uint16_t len, uint8_t *out, uint16_t *olen)
{
  if (len != 3u) return LINK_ERR_LENGTH;
  if (!unlocked()) return LINK_ERR_LOCKED;                  /* nothing is typed after a lock */
  if ((f.st != F_ACTIVE && f.st != F_TYPING) || p[0] != f.fill_id) return LINK_ERR_NO_FILL;
  if (f.st == F_TYPING) return LINK_ERR_BUSY;
  uint8_t idx = p[1], chunk = p[2];
  if (idx >= f.n) return LINK_ERR_VALUE;
  if (f.vidx != (int8_t)idx) {
    if (f.done & (1uL << idx)) {                            /* repeat after the last chunk */
      uint8_t d[2] = { 1, 0 };
      return answer(LINK_OK, d, 2, out, olen);
    }
    return LINK_ERR_VALUE;
  }
  if (chunk < f.chunk_next) {                               /* already typed: nothing again */
    uint8_t d[2] = { 1, 1 };
    return answer(LINK_OK, d, 2, out, olen);
  }
  if (chunk > f.chunk_next) return LINK_ERR_VALUE;
  if (!usb_is_configured()) return LINK_ERR_DEVICE;
  link_fill_release_poll();
  return type_chunk(true, olen);
}

#if INKVAULT_FLOW_GRANT
/* The grant does not cover this step: it ends, the host needs a new confirmation (reason 6). */
static uint8_t flow_refuse(const char *why, const char *moved_to, uint8_t *out, uint16_t *olen)
{
  char from[FILL_DOMAIN_MAX + 1u];
  snprintf(from, sizeof(from), "%s", f.domain);
  log_fill(moved_to ? AUDIT_MOVED : AUDIT_REFUSED, REASON_NEW_CONFIRM, moved_to ? moved_to : f.domain, f.entry_title,
           (uint16_t)f.done, why);
  end_fill(why);
  if (moved_to) (void)ui_link_moved(from, moved_to);
  f.poll_owner = false;
  uint8_t r = REASON_NEW_CONFIRM;
  return answer(LINK_ERR_DENIED, &r, 1, out, olen);
}

/* FILL_STEP fill_id, dlen + domain, kind, n, indices[n]: the next page of a flow grant. The
 * device re-checks everything a fill checks: same exact host, login / 2FA fields only, each field
 * once, step count and TTL. Answers 0 at once, the screen shows the step strip. */
static uint8_t cmd_step(const uint8_t *p, uint16_t len, uint8_t *out, uint16_t *olen)
{
  if (len < 5u) return LINK_ERR_LENGTH;
  uint8_t dl = p[1];
  if (2u + dl + 2u > len) return LINK_ERR_LENGTH;
  const char *dom = (const char *)&p[2];
  uint8_t kind = p[2u + dl], n = p[3u + dl];
  const uint8_t *idx = &p[4u + dl];
  if (4u + dl + n != len || n < 1u || n > MAX_TYPES) return LINK_ERR_LENGTH;
  if ((f.st != F_ACTIVE && f.st != F_TYPING) || p[0] != f.fill_id || !f.flow) return LINK_ERR_NO_FILL;
  if (f.st == F_TYPING || f.vidx >= 0) return LINK_ERR_BUSY;
  if (!fill_domain_ok(dom, dl)) return LINK_ERR_VALUE;
  char d[FILL_DOMAIN_MAX + 1u];
  memcpy(d, dom, dl);
  d[dl] = '\0';
  link_fill_release_poll();
  if (HAL_GetTick() - f.grant_t0 > f.ttl_ms) return flow_refuse("sign-in time over", NULL, out, olen);
  if (f.step >= f.max_steps) return flow_refuse("too many steps", NULL, out, olen);
  if (dl != f.dlen || memcmp(dom, f.domain, dl) != 0) return flow_refuse("sign-in moved", d, out, olen);
  if (kind != FILL_KIND_LOGIN && kind != FILL_KIND_TOTP) return flow_refuse("not a sign-in step", NULL, out, olen);
  uint32_t mask = 0;
  for (uint8_t k = 0; k < n; k++) {
    uint8_t i = idx[k];
    if (i >= f.n || f.types[i] == FILL_T_OTHER || !fill_type_allowed(kind, f.types[i]) || (f.done & (1uL << i)) ||
        (mask & (1uL << i))) {
      return flow_refuse("asked again", NULL, out, olen);    /* each field once per grant */
    }
    mask |= 1uL << i;
  }
  f.step++;
  f.step_mask = mask;
  log_fill(AUDIT_STEP, 0, f.domain, f.entry_title, (uint16_t)mask, kind == FILL_KIND_TOTP ? "2FA page" : "sign-in page");
  f.submitted = false;
  f.t0 = HAL_GetTick();
  ui_link_fill_step(f.step, f.max_steps);
  ui_link_fill(f.domain, f.entry_title, f.types, f.n, f.done, -1);
  *olen = 0;
  return LINK_OK;
}

#endif

uint8_t link_fill_cmd(uint8_t cmd, const uint8_t *p, uint16_t len, uint8_t *out, uint16_t *olen)
{
  *olen = 0;
  switch (cmd) {
    case LINK_CMD_POLL:
      if (len) return LINK_ERR_LENGTH;
      if (f.poll_pending) return LINK_PENDING;
      return answer(f.out_status, f.out, f.out_len, out, olen);
    case LINK_CMD_FILL_BEGIN:
      return cmd_begin(p, len, out, olen);
    case LINK_CMD_FILL_FIELD:
      return cmd_field(p, len, out, olen);
    case LINK_CMD_FILL_CONTINUE:
      return cmd_continue(p, len, out, olen);
#if INKVAULT_FLOW_GRANT
    case LINK_CMD_FILL_STEP:
      return cmd_step(p, len, out, olen);
#endif
    case LINK_CMD_FILL_END:
      if (len != 1u) return LINK_ERR_LENGTH;
      link_fill_release_poll();
      if ((f.st == F_ACTIVE || f.st == F_TYPING) && p[0] == f.fill_id) {
        end_fill(count_done() == count_fields() ? "fill done" : "computer ended it");
      }
#if INKVAULT_NEW_PASSWORD
      out[0] = np.active ? 1u : 0u;                       /* 1 = the owner confirms the new password now */
      *olen = 1;
#endif
      return LINK_OK;
    default:
      return LINK_ERR_UNKNOWN;
  }
}

bool link_fill_owns_poll(void) { return f.poll_owner; }

void link_fill_release_poll(void)
{
  if (!f.poll_pending) f.poll_owner = false;
}

void link_fill_cancel(void)
{
  if (f.st == F_ASK) refuse_waiting(REASON_CANCELLED, "fill cancelled", "nothing typed");
  else if (f.st != F_IDLE) end_fill("fill cancelled");
}

bool link_fill_active(void) { return f.st != F_IDLE; }

bool link_fill_host_known(const char *host)
{
  size_t dl = strlen(host);
  if (!unlocked() || dl == 0u || dl > FILL_DOMAIN_MAX) return false;
  for (uint16_t id = vlog_next(0); id != 0u; id = vlog_next(id)) {
    char h[FILL_HOST_MAX + 1u];
    uint16_t hl = entry_host(id, h, sizeof(h));
    if (hl && fill_host_match(h, hl, host, dl)) return true;
  }
  return false;
}

void link_fill_poll(void)
{
  bool conf = usb_is_configured();
  if (f.st != F_IDLE) {
    if (!unlocked()) {
      if (f.st == F_ASK) refuse_waiting(REASON_CANCELLED, "fill cancelled", "vault locked");
      else end_fill("vault locked");
    } else if (f.was_configured && !conf) {
      if (f.st == F_ASK) refuse_waiting(REASON_CANCELLED, "fill cancelled", "USB reset");
      else end_fill("USB reset");
    } else if (!usb_cdc_connected(USB_CDC_LINK)) {          /* the agent closed the port or died */
      if (f.st == F_ASK) refuse_waiting(REASON_CANCELLED, "fill cancelled", "agent gone");
      else end_fill("agent gone");
    }
  }
  f.was_configured = conf;
#if INKVAULT_NEW_PASSWORD
  if (np.active) newpw_poll();
#endif

  uint32_t now = HAL_GetTick();
  switch (f.st) {
    case F_ASK: {
      int a = ui_link_answer();
      if (a == 0 && now - f.t0 > ASK_TIMEOUT_MS) {
        refuse_waiting(REASON_TIMEOUT, "timed out", "nothing typed");
      } else if (a < 0) {
        uint8_t r = REASON_USER;
        log_fill(AUDIT_REFUSED, REASON_USER, f.domain, "", 0, "refused on the device");
        outcome(LINK_ERR_DENIED, &r, 1);
        ui_link_done(NULL, NULL, false);
        wipe_state();
      } else if (a > 0) {
        uint8_t sel = ui_link_choice();
        if (sel >= f.ncand) sel = 0;
        f.entry = f.cand[sel];
        f.totp_entry = f.cand_totp[sel];
        snprintf(f.entry_title, sizeof(f.entry_title), "%s", f.title[sel]);
#if INKVAULT_NEW_PASSWORD
        bool want_np = false;
        for (uint8_t i = 0; i < f.n; i++) want_np |= f.types[i] == FILL_T_NEW_PW;
        if (f.kind == FILL_KIND_CHANGE && want_np && !newpw_prepare()) {
          outcome(LINK_ERR_DEVICE, NULL, 0);
          ui_link_done("new password", "could not be stored", false);
          wipe_state();
          break;
        }
#endif
        f.next_id = (uint8_t)(f.next_id % 255u + 1u);
        f.fill_id = f.next_id;
        f.done = 0;
        f.typing = -1;
        f.vidx = -1;
        f.submitted = false;
        f.step = 0;
        f.step_mask = 0;
        f.grant_t0 = now;
        f.st = F_ACTIVE;
        f.t0 = now;
        uint8_t d[3u + TITLE_MAX + 2u];
        uint8_t tl = (uint8_t)strlen(f.entry_title);
        d[0] = f.fill_id;
        d[1] = f.n;
        d[2] = tl;
        memcpy(&d[3], f.entry_title, tl);
        int32_t days = expiry_days_of(f.entry);
        d[3u + tl] = (uint8_t)days;
        d[4u + tl] = (uint8_t)((uint16_t)days >> 8);
        outcome(LINK_OK, d, (uint8_t)(5u + tl));
        ui_link_fill(f.domain, f.entry_title, f.types, f.n, f.done, -1);
      }
      break;
    }
    case F_ACTIVE:
      if (ui_link_stopped()) end_fill("stopped on the device");
      else if (f.vidx >= 0 && now - f.t_chunk > CONTINUE_TIMEOUT_MS) end_fill("agent gone");   /* hung host */
      else if (f.flow && now - f.grant_t0 > f.ttl_ms) end_fill("sign-in time over");      /* flow grant TTL */
      else if (now - f.t0 > IDLE_TIMEOUT_MS) end_fill("60 s without a field");
      break;
    case F_TYPING:
      if (ui_link_stopped()) {
        end_fill("stopped on the device");
      } else if (!usb_kbd_busy()) {
        uint8_t d[2] = { 1, 0 };
        if (f.typing >= 0 && f.vidx == f.typing && f.vpos < f.vtotal) {
          d[1] = 1;                                         /* more chunks: wait for FILL_CONTINUE */
          f.t_chunk = now;
        } else {
          if (f.typing >= 0) f.done |= 1uL << (uint8_t)f.typing;
          f.vidx = -1;
          crypto_wipe(f.val, sizeof(f.val));
        }
        f.typing = -1;
        f.st = F_ACTIVE;
        f.t0 = now;
        outcome(LINK_OK, d, 2);
        ui_link_fill(f.domain, f.entry_title, f.types, f.n, f.done, d[1] ? f.vidx : -1);
      }
      break;
    default:
      break;
  }
}

void link_fill_status(char *out, uint32_t max)
{
  static const char *const names[] = { "idle", "waiting for the owner", "allowed", "typing" };
  int n = snprintf(out, max, "fill     %s, site %s, fields %u, typed %u, id %u", names[f.st],
                   f.st == F_IDLE ? "-" : f.domain, f.st == F_IDLE ? 0u : count_fields(),
                   f.st == F_IDLE ? 0u : count_done(), f.st == F_IDLE ? 0u : f.fill_id);
#if INKVAULT_NEW_PASSWORD
  if (np.active && n > 0 && (uint32_t)n < max) {
    snprintf(out + n, max - (uint32_t)n, ", new password: asking the owner (%s)", np.domain);   /* change password */
  }
#else
  (void)n;
#endif
}
