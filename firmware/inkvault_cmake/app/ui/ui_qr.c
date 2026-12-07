/* QR code of public data on the e-paper.
 *
 * Only an entry's site URL (http / https) is shown, reduced to scheme://host/path (no user info, no
 * query, no fragment): public, never a secret. The screen comes in
 * with a FULL refresh (crisp black/white modules), hides itself after QR_SITE_SECONDS or on B1, and
 * leaves with the fast black/white cleanup. Encoder: Nayuki qrcodegen (app/third_party/qrcodegen,
 * MIT), ECC M (L only if M does not fit version 10), versions 1..10. */
#include <stdio.h>
#include <string.h>

#include "crypto.h"
#include "main.h"
#include "qrcodegen.h"
#include "ui.h"
#include "ui_internal.h"

#define QR_MAX_VERSION  10
#define QR_SITE_SECONDS 120u
#define QR_TOP          15     /* white square y 15..142 */
#define QR_SQUARE       128
#define QR_MAX_SIDE     114    /* modules * scale, leaves a 7 px quiet zone */

static uint8_t qr[qrcodegen_BUFFER_LEN_FOR_VERSION(QR_MAX_VERSION)];
static uint8_t tmp[qrcodegen_BUFFER_LEN_FOR_VERSION(QR_MAX_VERSION)];

static struct {
  bool on;
  ui_screen_t back;
  uint32_t t0;
  uint8_t seg_drawn;
  char host[64];
  char scheme[8];
  char path[32];
} q;

static const ui_key_t K_NONE = { NULL, UK_NORMAL, -1 };

static char clean_url[200];   /* what is encoded: scheme://host/path, no query / fragment */

/* "https://host[:port]/path?x#y" -> scheme, host, path; clean_url = scheme://host/path. Refuses
 * user info ("user:pass@host", look-alike "bank.example@evil.example") and over-long hosts. */
static bool split_url(const char *url)
{
  const char *p;
  if (strncmp(url, "https://", 8) == 0) { snprintf(q.scheme, sizeof(q.scheme), "https"); p = url + 8; }
  else if (strncmp(url, "http://", 7) == 0) { snprintf(q.scheme, sizeof(q.scheme), "http"); p = url + 7; }
  else return false;
  size_t h = strcspn(p, "/?#");
  if (h == 0u || h >= sizeof(q.host) || memchr(p, '@', h) != NULL) return false;
  memcpy(q.host, p, h);
  q.host[h] = '\0';
  size_t pl = (p[h] == '/') ? strcspn(p + h, "?#") : 0u;      /* path only, no query or fragment */
  int n = snprintf(clean_url, sizeof(clean_url), "%s://%s%.*s", q.scheme, q.host, (int)pl, p + h);
  if (n < 0 || (size_t)n >= sizeof(clean_url)) return false;
  snprintf(q.path, sizeof(q.path), "%.*s", (int)(pl ? pl : 1u), pl ? p + h : "/");
  return true;
}

bool ui_qr_site(const char *url, ui_screen_t back)
{
  if (url == NULL || strlen(url) >= 200u || !split_url(url)) return false;
  bool ok = qrcodegen_encodeText(clean_url, tmp, qr, qrcodegen_Ecc_MEDIUM, 1, QR_MAX_VERSION, qrcodegen_Mask_AUTO,
                                 false) ||
            qrcodegen_encodeText(clean_url, tmp, qr, qrcodegen_Ecc_LOW, 1, QR_MAX_VERSION, qrcodegen_Mask_AUTO, false);
  memset(tmp, 0, sizeof(tmp));
  memset(clean_url, 0, sizeof(clean_url));
  if (!ok) return false;
  q.on = true;
  q.back = back;
  q.t0 = HAL_GetTick();
  q.seg_drawn = 0xFFu;
  ui_go(UI_QR, true);                           /* FULL: sharp modules, no ghost in them */
  return true;
}

void ui_qr_wipe(void)
{
  crypto_wipe(qr, sizeof(qr));
  crypto_wipe(&q, sizeof(q));
}

static void hide(void)
{
  ui_screen_t back = q.back;
  ui_qr_wipe();
  ui_go_clean(back);
}

static uint32_t seconds_left(void)
{
  uint32_t el = (HAL_GetTick() - q.t0) / 1000u;
  return el >= QR_SITE_SECONDS ? 0u : QR_SITE_SECONDS - el;
}

void ui_qr_render(bool full)
{
  (void)full;
  char s[40];
  ui_status_bar("qr code", "site", false);
  int n = q.on ? qrcodegen_getSize(qr) : 0;
  int sc = n * 4 <= QR_MAX_SIDE ? 4 : n * 3 <= QR_MAX_SIDE ? 3 : n * 2 <= QR_MAX_SIDE ? 2 : 0;
  if (sc == 0) {
    ui_text_center(70, "too long for QR", UF_12, GFX_BLACK);
  } else {
    int x0 = (UI_W - n * sc) / 2, y0 = QR_TOP + (QR_SQUARE - n * sc) / 2;
    for (int y = 0; y < n; y++) {
      for (int x = 0; x < n; x++) {
        if (qrcodegen_getModule(qr, x, y)) gfx_fill_rect(x0 + x * sc, y0 + y * sc, sc, sc, GFX_BLACK);
      }
    }
  }
  (void)ui_field(146, "opens");
  gfx_rect(2, 159, UI_W - 4, 21, GFX_BLACK);
  size_t hl = strlen(q.host);
  if (hl <= 15u) {
    ui_text_center(163, q.host, UF_14B, GFX_BLACK);
  } else {
    snprintf(s, sizeof(s), "%s%.19s", hl > 19u ? "\x05" : "", hl > 19u ? q.host + hl - 19u : q.host);   /* the end of a long host */
    ui_text_center(164, s, UF_12, GFX_BLACK);
  }
  snprintf(s, sizeof(s), "%s " UI_SYM_MIDDOT " %.10s%s", q.scheme, q.path, strlen(q.path) > 10u ? "\x05" : "");
  ui_text(UI_MARGIN, 183, s, UF_12, GFX_BLACK);
  ui_text(UI_MARGIN, 197, "public: no secret", UF_12, GFX_BLACK);

  int y = UI_BOTTOM - 10;
  uint32_t left = seconds_left();
  ui_text(UI_MARGIN, y - 12, "B1: hide", UF_12, GFX_BLACK);
  snprintf(s, sizeof(s), "%lus", (unsigned long)left);
  ui_text_right(UI_W - UI_MARGIN, y - 12, s, UF_12, GFX_BLACK);
  q.seg_drawn = (uint8_t)((left * 12u + QR_SITE_SECONDS - 1u) / QR_SITE_SECONDS);
  ui_progress(UI_MARGIN, y, UI_W - 2 * UI_MARGIN, 8, 12, q.seg_drawn);

  ui_key_t k[5] = { K_NONE, { "HIDE", UK_NORMAL, -1 }, K_NONE, K_NONE, K_NONE };
  ui_softkeys(k);
}

void ui_qr_event(const button_evt_t *e)
{
  if (e->type == BTN_EVT_SHORT && e->button == 1) hide();
}

void ui_qr_tick(void)
{
  if (ui_current() != UI_QR) return;
  if (!q.on) { ui_go_clean(UI_LIST); return; }
  uint32_t left = seconds_left();
  if (left == 0u) { hide(); return; }
  uint8_t seg = (uint8_t)((left * 12u + QR_SITE_SECONDS - 1u) / QR_SITE_SECONDS);
  if (seg != q.seg_drawn) ui_redraw();
}
