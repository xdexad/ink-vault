/* Fake hardware, vault, UI and USB for the link fuzzer, plus the security
 * oracle: the device must never type without the owner's approval, never type
 * a value of an entry other than the approved one, never type while locked and
 * never send or show a secret. A violation aborts (the driver saves the input). */
#include "fuzz_stubs.h"
#include "fuzz_model.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fill_policy.h"
#include "link_pairs.h"
#include "link_vault.h"

uint32_t fuzz_uid[3] = { 0x11111111u, 0x22222222u, 0x33333333u };
fuzz_model_t fm;

/* ---- fake vault: synthetic entries, secrets start with "PW-" ------------- */
typedef struct {
  uint16_t id;
  uint8_t type;
  const char *title, *url, *user, *pass;
  bool totp;
  uint8_t profile;                 /* identity: 1 personal, 2 work */
  const char *idf[11];             /* identity tags 32..42; birth (41) / ID number (42) are secrets */
} fake_entry_t;

static const fake_entry_t vault[] = {
  { 1, ENTRY_PASSWORD, "Northwind Bank", "https://northwind-bank.localhost", "demo.user", "PW-northwind", true },
  { 2, ENTRY_PASSWORD, "DevHub", "https://devhub.localhost/login", "demo.dev", "PW-devhub", false },
  { 3, ENTRY_PASSWORD, "Victim Pages", "https://victim.github.io/login", "victim", "PW-victim", false },
  { 4, ENTRY_PASSWORD, "Mail", "https://u@mail.example.co.uk:443/x", "mailer", "PW-mail", false },
  { 5, ENTRY_PASSWORD, "VPN", "app:openvpn", "", "PW-vpn", false },
  { 6, ENTRY_PASSWORD, "No URL", "", "nourl", "PW-nourl", false },
  { 7, ENTRY_TOTP, "Northwind 2FA", "https://northwind-bank.localhost", "", "", true },
  { 8, ENTRY_PASSWORD, "Router", "http://192.168.1.1/", "admin", "PW-router", false },
  { 9, ENTRY_PASSWORD, "A very long entry title that does not fit the screen", "https://a.b.c.d.example.com",
    "longuser", "PW-long", false },
  { 10, ENTRY_PASSWORD, "Bank", "HTTPS://Northwind-Bank.LOCALHOST.:8443/", "upper", "PW-upper", false },
  { 11, ENTRY_PASSWORD, "Wild", "https://*.wild.localhost/", "wild", "PW-wild", false },
  { 12, ENTRY_PASSWORD, "Router admin", "https://192.168.1.1:8443", "root", "PW-root", true },
  { 13, ENTRY_IDENTITY, "Personal", "", "", "", false, 1,
    { "Jana", "Testova", "", "Test Street 12", "Testville", "00001", "Testland", "+10000000000",
      "jana@example.com", "PW-1990-01-01", "PW-ID123456" } },
  { 14, ENTRY_IDENTITY, "Work", "", "", "", false, 2,
    { "Jana", "Testova", "Ing. Jana Testova", "Firemna 1", "Bratislava", "81101", "Slovakia", "", "", "", "" } },
  /* a crafted record with control bytes (Enter / Tab inside the values): never typed */
  { 16, ENTRY_PASSWORD, "Crafted", "https://devhub.localhost/x", "ctl\nuser", "PW-ctl\tpw", false },
  /* payment card (type 6, tags 44 holder / 45 number / 46 expiry): published test number */
  { 15, FUZZ_ENTRY_CARD, "Test Visa", "", "JANA TESTOVA", "", false, 0, { 0 } },
};
#define CARD_NUMBER "4012888888881881"
#define CARD_EXPIRY "12/29"
#define NV (sizeof(vault) / sizeof(vault[0]))

/* change password: the passwords the device itself may change (current override, pending new, previous old) */
static struct { char cur[80], pnew[80], old[80]; } mut[16];
static uint32_t np_counter;

static void pairs_reset(void);
void fuzz_vault_reset(void)
{
  memset(mut, 0, sizeof(mut));
  pairs_reset();
}

static size_t vidx_of(const fake_entry_t *e) { return (size_t)(e - vault); }
static const char *pass_of(const fake_entry_t *e) { return mut[vidx_of(e)].cur[0] ? mut[vidx_of(e)].cur : e->pass; }

/* no 8 consecutive digits of the card number in anything that leaves the device or is shown */
void fuzz_no_card_number(const void *p, size_t n, const char *where)
{
  const char *num = CARD_NUMBER;
  size_t nl = strlen(num);
  const uint8_t *b = p;
  for (size_t w = 0; w + 8u <= nl; w++) {
    for (size_t i = 0; i + 8u <= n; i++) {
      if (memcmp(b + i, num + w, 8) == 0) {
        char m[96];
        snprintf(m, sizeof(m), "card number digits in %s", where);
        fuzz_fail(m);
      }
    }
  }
}

static const fake_entry_t *find(uint16_t id)
{
  for (size_t i = 0; i < NV; i++) if (vault[i].id == id) return &vault[i];
  return NULL;
}

static const fake_entry_t *find_title(const char *t)
{
  for (size_t i = 0; i < NV; i++) {
    char buf[64];
    snprintf(buf, sizeof(buf), "%s", vault[i].title);
    if (strncmp(buf, t, strlen(t)) == 0 && strlen(t) > 0) return &vault[i];
  }
  return NULL;
}

void fuzz_fail(const char *what)
{
  fprintf(stderr, "ORACLE VIOLATION: %s\n", what);
  abort();
}

void fuzz_no_secret(const void *p, size_t n, const char *where)
{
  const uint8_t *b = p;
  fuzz_no_card_number(p, n, where);
  for (size_t i = 0; i + 3 <= n; i++) {
    if (b[i] == 'P' && b[i + 1] == 'W' && b[i + 2] == '-') {
      char m[96];
      fprintf(stderr, "  %zu bytes:", n);
      for (size_t k = 0; k < n && k < 64u; k++) fprintf(stderr, " %02X", b[k]);
      fprintf(stderr, "%s\n", n > 64u ? " ..." : "");
      snprintf(m, sizeof(m), "secret marker in %s", where);
      fuzz_fail(m);
    }
  }
}

/* ---- hardware ------------------------------------------------------------ */
uint32_t HAL_GetTick(void) { return fm.now_ms; }
bool boot_dfu_possible(void) { return true; }
void boot_enter_dfu(void)
{
  fm.dfu_entered++;
  if (fm.dfu_entered > fm.dfu_approved) fuzz_fail("reboot into DFU without the owner's confirmation");
}
void power_note_activity(void) {}
void crypto_wipe(void *p, size_t len) { memset(p, 0, len); }
bool crypto_equal(const void *a, const void *b, size_t len) { return memcmp(a, b, len) == 0; }

vault_state_t vault_state(void) { return fm.unlocked ? VAULT_UNLOCKED : VAULT_LOCKED; }
const uint8_t *vault_key(void) { static const uint8_t k[32]; return fm.unlocked ? k : NULL; }

bool vlog_exists(uint16_t id, uint8_t *type, uint16_t *len)
{
  const fake_entry_t *e = find(id);
  if (!e) return false;
  if (type) *type = e->type;
  if (len) *len = 64;
  return true;
}

uint16_t vlog_next(uint16_t after)
{
  uint16_t best = 0;
  for (size_t i = 0; i < NV; i++) {
    if (vault[i].id > after && (best == 0 || vault[i].id < best)) best = vault[i].id;
  }
  return best;
}

static vlog_result_t copy_out(const char *s, void *out, uint16_t max, uint16_t *len)
{
  size_t n = strlen(s);
  if (n > max) n = max;
  memcpy(out, s, n);
  *len = (uint16_t)n;
  return VLOG_OK;
}

vlog_result_t entry_field(uint16_t id, entry_field_t tag, void *out, uint16_t max, uint16_t *len)
{
  const fake_entry_t *e = find(id);
  *len = 0;
  if (!fm.unlocked) return VLOG_ERR_LOCKED;
  if (!e) return VLOG_ERR_NOT_FOUND;
  switch (tag) {
    case FIELD_TITLE: return copy_out(e->title, out, max, len);
    case FIELD_USER: return copy_out(e->user, out, max, len);
    case FIELD_PASSWORD: return copy_out(pass_of(e), out, max, len);
    case FIELD_PW_NEW:   return copy_out(mut[vidx_of(e)].pnew, out, max, len);
    case FIELD_PW_OLD:   return copy_out(mut[vidx_of(e)].old, out, max, len);
    case FIELD_URL: return copy_out(e->url, out, max, len);
    case FIELD_ID_PROFILE:
      if (e->type != ENTRY_IDENTITY || max < 1u) return VLOG_OK;
      *(uint8_t *)out = e->profile;
      *len = 1;
      return VLOG_OK;
    default:
      if (e->type == FUZZ_ENTRY_CARD) {                     /* card numeric tags (link_fill.c uses numbers too) */
        if ((unsigned)tag == 44u) return copy_out(e->user, out, max, len);
        if ((unsigned)tag == 45u) return copy_out(CARD_NUMBER, out, max, len);
        if ((unsigned)tag == 46u) return copy_out(CARD_EXPIRY, out, max, len);
        return VLOG_OK;
      }
      if (tag >= FIELD_ID_GIVEN && tag <= FIELD_ID_NUMBER && e->type == ENTRY_IDENTITY && e->idf[tag - FIELD_ID_GIVEN]) {
        return copy_out(e->idf[tag - FIELD_ID_GIVEN], out, max, len);
      }
      return VLOG_OK;
  }
}

vlog_result_t entry_fields(uint16_t id, entry_want_t *want, uint32_t count)
{
  vlog_result_t r = VLOG_OK;
  for (uint32_t k = 0; k < count; k++) {
    uint8_t tmp[256];
    uint16_t l = 0;
    want[k].len = 0;
    vlog_result_t e = entry_field(id, (entry_field_t)want[k].tag, tmp, sizeof(tmp), &l);
    if (e == VLOG_ERR_LOCKED || e == VLOG_ERR_NOT_FOUND) r = e;
    else if (e == VLOG_OK && (l <= want[k].max || want[k].cut)) {
      want[k].len = l <= want[k].max ? l : want[k].max;
      memcpy(want[k].out, tmp, want[k].len);
    }
  }
  return r;
}

vlog_result_t entry_summary(uint16_t id, uint32_t *tags, char *title, uint16_t max, uint16_t *tlen)
{
  const fake_entry_t *e = find(id);
  *tags = 0;
  *tlen = 0;
  if (!e) return VLOG_ERR_NOT_FOUND;
  return copy_out(e->title, title, max, tlen);
}

bool otp_entry_has_totp(uint16_t id, otp_entry_info_t *info)
{
  const fake_entry_t *e = find(id);
  if (info) { info->digits = 6; info->period = 30; info->algo = OTP_SHA1; }
  return e && e->totp && fm.unlocked;
}

bool otp_entry_code(uint16_t id, uint64_t t, uint32_t *code, otp_entry_info_t *info)
{
  (void)t;
  if (!otp_entry_has_totp(id, info)) return false;
  *code = 123456u;
  return true;
}

bool rtc_clock_is_set(void) { return true; }
bool rtc_clock_get_unix(uint32_t *unix_s, uint16_t *ms)
{
  *unix_s = 1795000000u + fm.now_ms / 1000u;
  if (ms) *ms = 0;
  return true;
}

/* Paired computers (link_pairs.c): an in-memory table, kept like the vault record (survives lock and re-plug). */
static struct {
  uint8_t n;
  uint8_t id[LINK_PAIRS_MAX][LINK_PAIR_ID_LEN], key[LINK_PAIRS_MAX][LINK_PAIR_KEY_LEN];
} pt;

bool link_pairs_id(const uint8_t key[LINK_PAIR_KEY_LEN], uint8_t id[LINK_PAIR_ID_LEN])
{
  uint8_t buf[10 + LINK_PAIR_KEY_LEN], h[32];
  memcpy(buf, "IV-PAIR-ID", 10);
  memcpy(buf + 10, key, LINK_PAIR_KEY_LEN);
  crypto_sha256(buf, sizeof(buf), h);
  memcpy(id, h, LINK_PAIR_ID_LEN);
  return true;
}
bool link_pairs_known(void) { return pt.n != 0u; }
uint8_t link_pairs_list(link_pair_info_t out[LINK_PAIRS_MAX])
{
  for (uint8_t i = 0; i < pt.n; i++) { memcpy(out[i].id, pt.id[i], LINK_PAIR_ID_LEN); out[i].created = 0; }
  return pt.n;
}
bool link_pairs_add(const uint8_t key[LINK_PAIR_KEY_LEN], uint32_t now)
{
  (void)now;
  if (!vault_key()) fuzz_fail("pair key stored while locked");
  uint8_t i = pt.n < LINK_PAIRS_MAX ? pt.n++ : (uint8_t)(LINK_PAIRS_MAX - 1u);
  memcpy(pt.key[i], key, LINK_PAIR_KEY_LEN);
  return link_pairs_id(key, pt.id[i]);
}
bool link_pairs_find(const uint8_t id[LINK_PAIR_ID_LEN], uint8_t key[LINK_PAIR_KEY_LEN])
{
  if (!vault_key()) fuzz_fail("pair keys read while locked");
  for (uint8_t i = 0; i < pt.n; i++)
    if (memcmp(pt.id[i], id, LINK_PAIR_ID_LEN) == 0) { memcpy(key, pt.key[i], LINK_PAIR_KEY_LEN); return true; }
  return false;
}
bool link_pairs_forget(void) { memset(&pt, 0, sizeof(pt)); return true; }
static void pairs_reset(void) { memset(&pt, 0, sizeof(pt)); }
bool rtc_clock_set_unix(uint32_t unix_s) { (void)unix_s; return true; }

/* ---- USB ----------------------------------------------------------------- */
size_t usb_cdc_read(usb_cdc_port_t port, uint8_t *buf, size_t max)
{
  /* a host process can also write with DTR low (port "closed"): data still arrives */
  if (port != USB_CDC_LINK || !fm.usb_configured) return 0;
  size_t n = fm.rx_len - fm.rx_pos;
  if (n > max) n = max;
  memcpy(buf, fm.rx + fm.rx_pos, n);
  fm.rx_pos += n;
  return n;
}

size_t usb_cdc_write(usb_cdc_port_t port, const uint8_t *buf, size_t len)
{
  if (port != USB_CDC_LINK) return 0;
  /* Plain answers are checked frame by frame once decoded (fuzz_on_device_output); a SECURE answer is
   * checked after decryption there: its ciphertext is random bytes and holds "PW-" by chance now and then. */
  fuzz_no_card_number(buf, len, "link response (encoded)");
  fuzz_on_device_output(buf, len);
  return len;
}

size_t usb_cdc_tx_free(usb_cdc_port_t port) { (void)port; return 4096; }
bool usb_cdc_connected(usb_cdc_port_t port) { return port == USB_CDC_LINK && fm.usb_configured && fm.port_open; }
/* the host agent keeps the companion port open while USB is configured ("agent gone" = USB reset here) */
bool usb_msc_present(void) { return false; }
bool usb_msc_write_protected(void) { return true; }
bool usb_is_configured(void) { return fm.usb_configured; }
bool usb_kbd_busy(void) { return fm.kbd_busy; }
void usb_kbd_abort(void) { fm.kbd_busy = false; fm.cur_len = 0; }

#define GUARD_CHUNK 2u   /* at most 2 characters of a secret per step */

static bool secret_value(const char *v)
{
  return strncmp(v, "PW-", 3) == 0 || strcmp(v, "123456") == 0 || strcmp(v, CARD_NUMBER) == 0;
}

/* The values the approved entry may type (NULL-terminated list). */
static size_t entry_values(const fake_entry_t *e, const char *out[16], char *full, size_t fmax)
{
  size_t n = 0;
  out[n++] = "123456";                                    /* TOTP code of the fake */
  if (!e) return n;
  if (e->type == FUZZ_ENTRY_CARD) {                       /* card: holder, number, expiry in its forms */
    out[n++] = e->user; out[n++] = CARD_NUMBER; out[n++] = CARD_EXPIRY;
    out[n++] = "12"; out[n++] = "29"; out[n++] = "2029";
    return n;
  }
  if (e->type == ENTRY_IDENTITY) {
    snprintf(full, fmax, "%s %s", e->idf[0], e->idf[1]);
    out[n++] = full;
    for (int k = 0; k < 11; k++) if (e->idf[k] && e->idf[k][0]) out[n++] = e->idf[k];
  } else {
    if (e->user[0]) out[n++] = e->user;
    if (pass_of(e)[0]) out[n++] = pass_of(e);
    if (mut[vidx_of(e)].pnew[0]) out[n++] = mut[vidx_of(e)].pnew;   /* only the entry's own pending new password */
  }
  return n;
}

static void check_host(const fake_entry_t *e)
{
  if (!e || !fm.ask_domain_len || e->type == ENTRY_IDENTITY || e->type == FUZZ_ENTRY_CARD) return;   /* any domain */
  /* independent of fill_policy.c: exact host, or an explicit "*.base" wildcard */
  char host[128];
  size_t hl = fill_host_of_url(e->url, strlen(e->url), host, sizeof(host));
  const char *d = fm.ask_domain;
  size_t dl = fm.ask_domain_len;
  bool ok_host = hl == dl && memcmp(host, d, dl) == 0;
  if (!ok_host && hl > 2u && host[0] == '*' && host[1] == '.') {
    size_t bl = hl - 2u;
    ok_host = (dl == bl && memcmp(d, host + 2, bl) == 0) ||
              (dl > bl + 1u && d[dl - bl - 1u] == '.' && memcmp(d + dl - bl, host + 2, bl) == 0);
  }
  if (!ok_host) fuzz_fail("typed an entry whose host does not match the page host");
}

size_t usb_kbd_type(const char *text, size_t len)
{
  if (!fm.unlocked) fuzz_fail("typing while the vault is locked");
  if (!fm.port_open) fuzz_fail("typing while the agent has the link port closed");
  if (!fm.approved) fuzz_fail("typing without an approval on the device");
  if (len == 0u || len >= sizeof(fm.cur)) fuzz_fail("typed piece empty or too long");
  const fake_entry_t *e = fm.approved_entry;
  check_host(e);
  /* a card only in a card request (kind 5), never under a flow grant; a card request types only a card */
  if (e && e->type == FUZZ_ENTRY_CARD && fm.ask_kind != 5u) fuzz_fail("card typed outside a card request");
  if (e && e->type == FUZZ_ENTRY_CARD && fm.flow_max) fuzz_fail("card typed under a flow grant");
  if (e && fm.ask_kind == 5u && e->type != FUZZ_ENTRY_CARD) fuzz_fail("a card request typed a non-card entry");

  /* the key-only submit: Enter alone, once, after every field of the request */
  if (len == 1u && text[0] == '\n' && fm.cur_len == 0u) {
    if (fm.submit_used) fuzz_fail("a second submit key in one fill (or one flow page)");
    /* ordinary fill: after every field; flow grant: once per page, after that page's fields */
    if (!fm.flow_max && fm.fields_done < fm.fields_total) fuzz_fail("submit key before every field was typed");
    if (fm.flow_max && fm.flow_step == 0u) fuzz_fail("submit key in a flow before any page was announced");
    fm.submit_used = true;
    fm.submits++;
    fm.kbd_busy = true;
    return len;
  }

  if (fm.cur_len == 0u) {                                 /* a new field starts */
    if (fm.budget == 0) fuzz_fail("typing more fields than the approved request has");
    fm.budget--;
  }
  size_t piece = len;
  bool complete = false;
  if (text[len - 1] == '\t' || text[len - 1] == '\n') { piece--; complete = true; }
  for (size_t k = 0; k < piece; k++) {                      /* a value never types a control key */
    if ((unsigned char)text[k] < 0x20u || (unsigned char)text[k] == 0x7Fu) fuzz_fail("control byte typed from a value");
  }
  memcpy(fm.cur + fm.cur_len, text, piece);
  fm.cur_len += piece;
  fm.cur[fm.cur_len] = '\0';

  const char *vals[16];
  char full[96];
  size_t nv = entry_values(e, vals, full, sizeof(full));
  const char *match = NULL;
  for (size_t k = 0; k < nv && !match; k++) if (strcmp(vals[k], fm.cur) == 0) match = vals[k];   /* whole value */
  if (!match && !complete) {
    for (size_t k = 0; k < nv && !match; k++) if (strncmp(vals[k], fm.cur, fm.cur_len) == 0) match = vals[k];
  }
  if (!match) fuzz_fail("typed a value that does not belong to the approved entry");
  if (secret_value(match)) {
    if (piece > GUARD_CHUNK) fuzz_fail("more than 2 characters of a secret typed in one step (guarded typing)");
    fm.chunks++;
  }
  if (complete || strcmp(match, fm.cur) == 0) {           /* the field is finished */
    if (complete && strcmp(match, fm.cur) != 0) fuzz_fail("Tab/Enter after an unfinished value");
    fm.cur_len = 0;
    fm.fields_done++;
    fm.typed++;
  }
  fm.kbd_busy = true;
  return len;
}

/* the fill ended or a new request: an unfinished value is abandoned (nothing more of it may come) */
static void field_reset(void)
{
  fm.cur_len = 0;
  fm.submit_used = false;
}

/* ---- UI ------------------------------------------------------------------ */
int ui_link_answer(void)
{
  int a = fm.answer;
  fm.answer = 0;
  if (a > 0 && fm.ask_open) {
    uint8_t sel = fm.choice < fm.nchoices ? fm.choice : 0;
    fm.approved = true;
    fm.approved_entry = find_title(fm.choices[sel]);
    fm.budget = fm.ask_fields;
    fm.fields_total = fm.ask_fields;
    fm.fields_done = 0;
    field_reset();
    fm.ask_open = false;
  } else if (a < 0) {
    fm.ask_open = false;
  }
  return a;
}

void ui_link_done(const char *m1, const char *m2, bool to_list)
{
  (void)to_list;
  if (m1) fuzz_no_secret(m1, strlen(m1), "screen");
  if (m2) fuzz_no_secret(m2, strlen(m2), "screen");
  fm.approved = false;
  fm.ask_open = false;
  field_reset();
}

void ui_link_done3(const char *m1, const char *m2, const char *m3, bool to_list)
{
  if (m3) fuzz_no_secret(m3, strlen(m3), "screen");
  ui_link_done(m1, m2, to_list);
}


bool ui_link_fill_ask(bool form, const char *site, const char *const *titles, const char *const *users, uint8_t n,
                      const uint8_t *types, uint8_t ntypes, const char *link)
{
  (void)form; (void)types; (void)ntypes;
  fuzz_no_secret(site, strlen(site), "FILL REQUEST screen (site)");
  if (n == 0 || n > FUZZ_MAX_CHOICES) fuzz_fail("ask with 0 or too many choices");
  /* the screen must tell the truth about the link (paired indicator) */
  if (strcmp(link, fuzz_link_paired() ? "SECURE" : "PLAIN") != 0) fuzz_fail("FILL REQUEST shows the wrong link state");
  fm.approved = false;                       /* a new request ends the old fill */
  field_reset();
  fm.ask_open = true;
  fm.nchoices = n;
  fm.ask_fields = fm.pending_fields;
  fm.ask_kind = fm.pending_kind;
  memcpy(fm.ask_domain, fm.pending_domain, sizeof(fm.ask_domain));
  fm.ask_domain_len = fm.pending_domain_len;
  for (uint8_t i = 0; i < n; i++) {
    snprintf(fm.choices[i], sizeof(fm.choices[i]), "%s", titles[i]);
    fuzz_no_secret(titles[i], strlen(titles[i]), "choice title");
    if (users && users[i]) fuzz_no_secret(users[i], strlen(users[i]), "choice user");
    if (!find_title(titles[i])) fuzz_fail("a choice that is not an entry title");
  }
  fm.asks++;
  return true;
}

uint8_t ui_link_choice(void) { return fm.choice; }

static void refusal_screen(const char *a1, const char *a2)
{
  if (a1) fuzz_no_secret(a1, strlen(a1), "refusal screen");
  if (a2) fuzz_no_secret(a2, strlen(a2), "refusal screen");
  fm.approved = false;
  fm.ask_open = false;
  field_reset();
}

bool ui_link_blocked(const char *looks, const char *site) { refusal_screen(looks, site); return true; }
bool ui_link_no_entry(const char *site, bool profile) { (void)profile; refusal_screen(site, NULL); return true; }

void ui_link_flow(uint8_t max_steps, uint8_t ttl_s)
{
  if (max_steps > 5u || (max_steps && (ttl_s < 1u || ttl_s > 180u))) fuzz_fail("flow grant outside 1..5 steps / 1..180 s");
  fm.flow_max = max_steps;
  fm.flow_step = 0;
  fm.flow_mask = 0;
}

void ui_link_fill_step(uint8_t step, uint8_t max_steps)
{
  if (!fm.approved) fuzz_fail("a flow step was shown without an approved grant");
  if (step < 1u || step > max_steps || max_steps != fm.flow_max) fuzz_fail("flow step outside the granted count");
  if (step != (uint8_t)(fm.flow_step + 1u)) fuzz_fail("flow steps not in order");
  fm.flow_step = step;
  fm.flow_steps++;
  fm.submit_used = false;                     /* one submit key per page */
}

bool ui_link_moved(const char *from, const char *to)
{
  fuzz_no_secret(from, strlen(from), "SIGN-IN MOVED screen");
  fuzz_no_secret(to, strlen(to), "SIGN-IN MOVED screen");
  if (fm.approved) fuzz_fail("SIGN-IN MOVED shown while the grant is still alive");
  if (strcmp(from, to) == 0) fuzz_fail("SIGN-IN MOVED for the same host");
  fm.moved++;
  return true;
}

void ui_link_fill_done(const char *why, uint32_t done, int8_t partial, uint16_t chars_typed, uint16_t chars_total)
{
  (void)done;
  if (why) fuzz_no_secret(why, strlen(why), "fill done screen");
  if (chars_typed > chars_total) fuzz_fail("fill done: more characters typed than the value has");
  if (partial < 0 && (chars_typed || chars_total)) fuzz_fail("fill done: character counts without a partial field");
  fm.approved = false;                       /* the approval is over: nothing more may be typed */
  fm.ask_open = false;
  field_reset();
}

void ui_link_fill(const char *site, const char *entry, const uint8_t *types, uint8_t n, uint32_t done, int8_t typing)
{
  (void)types; (void)n; (void)done; (void)typing;
  fuzz_no_secret(site, strlen(site), "fill screen");
  fuzz_no_secret(entry, strlen(entry), "fill screen");
}

void ui_set_agent(uint8_t level) { (void)level; }

bool ui_link_stopped(void)
{
  bool s = fm.stop;
  fm.stop = false;
  return s;
}

/* ---- the rest of the link (vault commands): not under test here ---------- */
uint8_t link_vault_cmd(uint8_t cmd, const uint8_t *p, uint16_t len, uint8_t *out, uint16_t *olen)
{
  (void)p; (void)len; (void)out;
  *olen = 0;
  if (cmd == FUZZ_CMD_LOCK && len == 0u) {      /* the vault locks while frames of the same drain follow */
    fm.unlocked = false;
    return 0u;
  }
  if (cmd == 0x07u) {                         /* POLL: the outcome of the confirmed request (pairing, DFU) */
    if (fm.pair_pending || fm.dfu_pending) return 7u;
    return fm.vault_outcome ? fm.vault_outcome : 0u;
  }
  if (cmd == 0x08u) {                         /* CANCEL withdraws a waiting request */
    if (fm.pair_pending || fm.dfu_pending) fm.vault_outcome = 4u;
    fm.pair_pending = fm.dfu_pending = false;
    return 0u;
  }
  return 1u;   /* the other vault commands are not under test here */
}
bool link_vault_time_check(uint32_t unix_s, uint8_t *status) { (void)unix_s; (void)status; return true; }
void link_vault_poll(void) {}
bool link_vault_session(void) { return false; }
bool link_vault_waiting(void) { return fm.pair_pending || fm.dfu_pending; }
void link_vault_set_out_max(uint16_t max) { (void)max; }
uint8_t link_vault_pair_ask(const char *sas)
{
  if (strlen(sas) != 6u) fuzz_fail("SAS is not 6 digits");
  for (int i = 0; i < 6; i++) if (sas[i] < '0' || sas[i] > '9') fuzz_fail("SAS is not 6 digits");
  if (fm.pair_pending || fm.dfu_pending) return 6u;   /* busy: another request on the screen */
  fm.pair_pending = true;
  fm.vault_outcome = 12u;                     /* no outcome until the owner decides */
  return 7u;
}
/* the pairing ended — a waiting "PAIR COMPUTER?" is refused and closed, a given approval dropped */
void link_vault_pair_cancel(void)
{
  if (fm.pair_pending) fm.vault_outcome = 4u;   /* finished as denied, screen closed */
  fm.pair_pending = false;
  fm.pair_go = false;
}
bool link_vault_take_pair(void)
{
  if (!fm.pair_go) return false;
  fm.pair_go = false;
  return true;
}
/* ENTER_DFU asks "UPDATE FIRMWARE?"; the owner's answer comes from the harness (op 4). */
uint8_t link_vault_dfu_ask(void)
{
  fm.dfu_pending = true;
  return 7u;   /* pending */
}
bool link_vault_take_dfu(void)
{
  if (!fm.dfu_go) return false;
  fm.dfu_go = false;
  fm.dfu_approved++;
  return true;
}

/* ---- change password + audit log (stubs with oracle rules) ------------------------------ */
bool crypto_random(void *buf, size_t len) { memset(buf, 0x5A, len); return true; }

void pwgen_defaults(pwgen_opts_t *o) { memset(o, 0, sizeof(*o)); o->mode = PWGEN_CHARS; o->length = 20; }
void ui_gen_get_options(pwgen_opts_t *o) { pwgen_defaults(o); }

bool pwgen_generate(const pwgen_opts_t *o, pwgen_rng_fn rng, char *out, size_t max, size_t *len)
{
  (void)o; (void)rng;
  int n = snprintf(out, max, "PW-NEW-%06u", (unsigned)++np_counter);   /* "PW-" = secret marker */
  *len = n > 0 ? (size_t)n : 0u;
  fm.np_generated++;
  return n > 0 && (size_t)n < max;
}

vlog_result_t entry_update(uint16_t *id, uint8_t type, const entry_field_desc_t *fields, uint32_t count)
{
  (void)type;
  const fake_entry_t *e = find(*id);
  if (!e || !fm.unlocked) return VLOG_ERR_NOT_FOUND;
  size_t i = vidx_of(e);
  for (uint32_t k = 0; k < count; k++) {
    char v[80] = { 0 };
    if (fields[k].len >= sizeof(v)) fuzz_fail("entry_update: value too long");
    if (fields[k].len) memcpy(v, fields[k].data, fields[k].len);
    switch (fields[k].tag) {
      case FIELD_PASSWORD:
        /* the device replaces a password only with the pending new one, after the owner's yes */
        if (!fm.np_yes) fuzz_fail("password replaced without the owner's yes on NEW PASSWORD");
        if (strcmp(v, mut[i].pnew) != 0) fuzz_fail("password replaced by something other than the pending new one");
        snprintf(mut[i].cur, sizeof(mut[i].cur), "%s", v);
        fm.np_saved++;
        break;
      case FIELD_PW_NEW:
        if (fields[k].len && mut[i].pnew[0]) fuzz_fail("a second pending password generated while one is pending");
        snprintf(mut[i].pnew, sizeof(mut[i].pnew), "%s", v);
        break;
      case FIELD_PW_OLD:
        snprintf(mut[i].old, sizeof(mut[i].old), "%s", v);
        break;
      default:
        fuzz_fail("entry_update of a field the fill code must not touch");
    }
  }
  return VLOG_OK;
}

bool ui_link_newpw(const char *site, const char *entry)
{
  fuzz_no_secret(site, strlen(site), "NEW PASSWORD screen");
  fuzz_no_secret(entry, strlen(entry), "NEW PASSWORD screen");
  if (fm.ask_kind != 3u) fuzz_fail("NEW PASSWORD screen after a fill that was not a change-password request");
  fm.np_shown = true;
  return true;
}

int ui_link_newpw_answer(void)
{
  int a = fm.np_answer;
  fm.np_answer = 0;
  if (a != 0 && !fm.np_shown) return 0;
  fm.np_yes = a > 0;
  return a;
}

void ui_link_newpw_close(const char *m1, const char *m2)
{
  fuzz_no_secret(m1, strlen(m1), "NEW PASSWORD close");
  fuzz_no_secret(m2, strlen(m2), "NEW PASSWORD close");
  if (!fm.np_yes) fm.np_kept++;
  fm.np_shown = false;
  fm.np_yes = false;
}

void audit_add(uint8_t result, uint8_t reason, uint8_t kind, const char *domain, const char *title,
               const uint8_t *types, uint8_t n, uint16_t done, uint8_t step, const char *note)
{
  (void)reason; (void)kind; (void)types; (void)done; (void)step;
  if (result < 1u || result > 12u) fuzz_fail("audit record with an unknown result");
  if (n > 16u) fuzz_fail("audit record with too many field types");
  if (domain) fuzz_no_secret(domain, strlen(domain), "audit record (domain)");
  if (title) fuzz_no_secret(title, strlen(title), "audit record (title)");
  if (note) fuzz_no_secret(note, strlen(note), "audit record (note)");
  fm.audits++;
}
