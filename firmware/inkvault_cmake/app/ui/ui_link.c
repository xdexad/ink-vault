/* Companion request screen: the host asked for something that needs the
 * owner's consent (access to the entry list, a new or changed entry, a
 * deletion, a large clock change). The request is shown in plain words;
 * holding B4 for a second allows it, B1 refuses. Nothing secret is shown.
 *
 * The link module (app/link/link_vault.c) asks with ui_link_ask() and polls
 * ui_link_answer(); this module never calls back into the link.
 *
 * A restore continues on the same screen: the six backup words are entered
 * with the word picker (ui_words.c), then the key derivation shows progress. */
#include <stdio.h>
#include <string.h>

#include "backup.h"
#include "crypto.h"
#include "main.h"
#include "ui.h"
#include "ui_internal.h"
#include "vault.h"

#define LINES 5

typedef enum { LM_ASK = 0, LM_WORDS, LM_PROGRESS } link_mode_t;

static struct {
  ui_screen_t back;
  bool back_full;
  int8_t answer;            /* 0 waiting, 1 allowed, -1 refused */
  bool active;
  char head[20];
  char line[LINES][22];
  link_mode_t mode;
  int8_t words;             /* LM_WORDS: 0 entering, 1 complete, -1 cancelled */
  bool retry;               /* the words did not match */
  char what[22];            /* LM_PROGRESS */
  uint8_t percent;
} l;

/* Screens a request may interrupt: nothing half-entered or secret is lost. */
static bool interruptible(ui_screen_t s)
{
  switch (s) {
    case UI_LOCK: case UI_NOVAULT: case UI_DENIED: case UI_WIPED:
    case UI_LIST: case UI_ENTRY: case UI_TOTP: case UI_MESSAGE:
    case UI_MENU: case UI_ABOUT:
      return true;
    default:                 /* boot, PIN, typing, generator, settings, sleep, another request */
      return false;
  }
}

bool ui_link_ask(const char *head, const char *const lines[LINES])
{
  ui_screen_t cur = ui_current();
  if (!interruptible(cur)) return false;
  l.back = cur;
  /* a password may have been shown on the entry screen: clear its ghost */
  l.back_full = (cur == UI_ENTRY);
  ui_vault_hide_secrets();
  l.answer = 0;
  l.active = true;
  l.mode = LM_ASK;
  snprintf(l.head, sizeof(l.head), "%s", head);
  for (int i = 0; i < LINES; i++) snprintf(l.line[i], sizeof(l.line[i]), "%s", lines[i] ? lines[i] : "");
  ui_go(UI_LINK, l.back_full);
  return true;
}

int ui_link_answer(void)
{
  if (!l.active) return -1;
  if (l.answer == 0 && ui_current() != UI_LINK) l.answer = -1;   /* locked or left meanwhile */
  return l.answer;
}

/* Request finished (or cancelled by the host): the screen goes away. With a
 * message it is shown for a moment, then the list (entries may have changed)
 * or the screen the request interrupted. */
void ui_link_words(bool retry)
{
  if (!l.active || ui_current() != UI_LINK) return;
  ui_words_reset();
  l.mode = LM_WORDS;
  l.words = 0;
  l.retry = retry;
  ui_redraw();
}

int ui_link_words_result(uint16_t idx[BACKUP_WORDS])
{
  if (!l.active || ui_current() != UI_LINK || l.mode != LM_WORDS || l.words < 0) return -1;
  if (l.words == 0) return 0;
  ui_words_take(idx);
  l.words = 0;
  return 1;
}

void ui_link_progress(const char *what, uint8_t percent)
{
  if (!l.active || ui_current() != UI_LINK) return;
  l.mode = LM_PROGRESS;
  snprintf(l.what, sizeof(l.what), "%s", what);
  l.percent = percent;
  ui_redraw();
}

/* Screens a notice may replace (nothing is being entered there). */
void ui_link_notice(const char *m1, const char *m2)
{
  ui_vault_mark_dirty();
  ui_screen_t cur = ui_current();
  if (!interruptible(cur) || cur == UI_ENTRY || cur == UI_TOTP) {
    ui_redraw();
    return;
  }
  ui_message("companion", m1, m2, "", vault_key() != NULL ? UI_LIST : cur, 4000);
}

void ui_link_done(const char *msg1, const char *msg2, bool to_list)
{
  bool on_screen = l.active && ui_current() == UI_LINK;
  l.active = false;
  l.mode = LM_ASK;
  ui_words_reset();
  if (!on_screen) return;
  ui_screen_t next = (to_list && vault_key() != NULL) ? UI_LIST : l.back;
  if (msg1) {
    ui_message("companion", msg1, msg2, "", next, 2500);
  } else {
    ui_go(next, false);
  }
}

static void render_words(void)
{
  ui_status_bar("companion", "restore", false);
  gfx_rect(4, 18, UI_W - 8, 22, GFX_BLACK);
  ui_text_center(22, "BACKUP WORDS", UF_14B, GFX_BLACK);
  char s[22];
  snprintf(s, sizeof(s), "word %u of %u", ui_words_done() + 1u, BACKUP_WORDS);
  ui_text(UI_MARGIN, 44, s, UF_12, GFX_BLACK);
  ui_progress(UI_W - UI_MARGIN - 42, 45, 42, 9, BACKUP_WORDS, ui_words_done());
  if (l.retry && ui_words_done() == 0u) ui_text(UI_MARGIN, 57, "no match. again:", UF_12, GFX_BLACK);
  else ui_text(UI_MARGIN, 57, "pick its range:", UF_12, GFX_BLACK);
  ui_key_t k[5] = { { NULL, UK_NORMAL, -1 }, { NULL, UK_NORMAL, -1 }, { NULL, UK_NORMAL, -1 },
                    { NULL, UK_NORMAL, -1 }, { NULL, UK_NORMAL, -1 } };
  ui_words_render(74, k);
  ui_hline_dotted(UI_MARGIN, 212, UI_W - 2 * UI_MARGIN);
  ui_text(UI_MARGIN, 217, "hold B1: back", UF_12, GFX_BLACK);
  ui_text(UI_MARGIN, 230, "hold B2: cancel", UF_12, GFX_BLACK);
  ui_softkeys(k);
}

static void render_progress(void)
{
  ui_status_bar("companion", "restore", false);
  ui_text_center(90, l.what, UF_14B, GFX_BLACK);
  ui_progress(UI_MARGIN + 8, 116, UI_W - 2 * UI_MARGIN - 16, 12, 20, l.percent / 5);
  ui_text_center(140, "a few seconds", UF_12, GFX_BLACK);
  ui_key_t k[5] = { { NULL, UK_NORMAL, -1 }, { NULL, UK_NORMAL, -1 }, { NULL, UK_NORMAL, -1 },
                    { NULL, UK_NORMAL, -1 }, { NULL, UK_NORMAL, -1 } };
  ui_softkeys(k);
}

void ui_link_render(bool full)
{
  (void)full;
  if (l.mode == LM_WORDS) { render_words(); return; }
  if (l.mode == LM_PROGRESS) { render_progress(); return; }
  ui_status_bar("companion", "request", false);
  gfx_rect(4, 18, UI_W - 8, 26, GFX_BLACK);
  ui_text_center(24, l.head, UF_14B, GFX_BLACK);
  for (int i = 0; i < LINES; i++) ui_text(UI_MARGIN, 52 + 14 * i, l.line[i], UF_12, GFX_BLACK);
  ui_hline_dotted(UI_MARGIN, 128, UI_W - 2 * UI_MARGIN);
  ui_text(UI_MARGIN, 136, "asked by the", UF_12, GFX_BLACK);
  ui_text(UI_MARGIN, 149, "computer. not you?", UF_12, GFX_BLACK);
  ui_text(UI_MARGIN, 162, "press DENY.", UF_12, GFX_BLACK);
  ui_text(UI_MARGIN, 186, "hold B4 for 1 s", UF_12, GFX_BLACK);
  ui_text(UI_MARGIN, 199, "to allow", UF_12, GFX_BLACK);
  ui_key_t k[5] = { { NULL, UK_NORMAL, -1 }, { "DENY", UK_NORMAL, -1 }, { NULL, UK_NORMAL, -1 },
                    { NULL, UK_NORMAL, -1 }, { "ALLOW", UK_PRIMARY, -1 } };
  ui_softkeys(k);
}

void ui_link_event(const button_evt_t *e)
{
  if (l.mode == LM_WORDS) {
    if (l.words == 0) l.words = (int8_t)ui_words_event(e);
    return;
  }
  if (l.mode == LM_PROGRESS) return;
  if (e->type == BTN_EVT_SHORT && e->button == 1) {
    l.answer = -1;
    ui_go(l.back, false);
    l.active = false;
  } else if (e->type == BTN_EVT_LONG && e->button == 4) {
    l.answer = 1;            /* the link executes it and calls ui_link_done() */
  }
}
