/* Backup words setup (menu -> backup words).
 *
 * The device draws six words from the EFF list with the TRNG and shows them
 * once; the owner writes them on paper. Two quick questions ("which is word
 * 4?", four choices on the four buttons) check that they were written down,
 * then the backup key is derived (PBKDF2, a few seconds, shown as progress)
 * and stored in the vault. The words themselves are never stored. Leaving
 * the flow redraws with a FULL refresh so no ghost of the words stays. */
#include <stdio.h>
#include <string.h>

#include "backup.h"
#include "crypto.h"
#include "pwgen.h"
#include "ui.h"
#include "ui_internal.h"
#include "vault.h"
#include "wordlist.h"
#include "secret_ram.h"

#define QUIZ_ROUNDS 2u

typedef enum { BK_INTRO = 0, BK_SHOW, BK_QUIZ, BK_SAVE } bk_phase_t;

static struct {
  bk_phase_t phase;
  bool replace;                        /* a key exists already */
  bool wrong;                          /* last quiz answer was wrong */
  uint16_t idx[BACKUP_WORDS];
  uint8_t pos[QUIZ_ROUNDS];            /* word positions asked */
  uint8_t round;
  uint16_t choice[4];                  /* word numbers on the four quadrants */
  uint8_t right;                       /* quadrant of the right answer */
  uint8_t shown;                       /* progress shown (percent) */
  char label[4][7];
} b SECRET_RAM_APP;

static bool rng(void *buf, size_t len) { return crypto_random(buf, len); }

static bool rnd(uint32_t n, uint32_t *v) { return pwgen_uniform(rng, n, v); }

void ui_backup_wipe(void)
{
  if (b.phase == BK_SAVE) backup_kdf_abort();
  crypto_wipe(&b, sizeof(b));
}

static void leave(void)
{
  ui_backup_wipe();
  ui_go_clean(UI_MENU);                 /* fast B/W cleanup: no ghost of the words */
}

void ui_backup_open(void)
{
  crypto_wipe(&b, sizeof(b));
  b.phase = BK_INTRO;
  b.replace = backup_key_exists();
  ui_go(UI_BACKUP, false);
}

/* New question: word pos[round] among three other random words. */
static bool make_quiz(void)
{
  uint32_t v;
  if (!rnd(4, &v)) return false;
  b.right = (uint8_t)v;
  uint16_t want = b.idx[b.pos[b.round]];
  for (uint8_t q = 0; q < 4; q++) {
    if (q == b.right) {
      b.choice[q] = want;
      continue;
    }
    bool dup;
    do {
      if (!rnd(BACKUP_WORD_COUNT, &v)) return false;
      dup = (v == want);
      for (uint8_t k = 0; k < q; k++) dup = dup || b.choice[k] == v;
    } while (dup);
    b.choice[q] = (uint16_t)v;
  }
  return true;
}

static bool start_quiz(void)
{
  uint32_t a, c;
  if (!rnd(BACKUP_WORDS, &a)) return false;
  do {
    if (!rnd(BACKUP_WORDS, &c)) return false;
  } while (c == a);
  b.pos[0] = (uint8_t)(a < c ? a : c);    /* ask in reading order */
  b.pos[1] = (uint8_t)(a < c ? c : a);
  b.round = 0;
  return make_quiz();
}

static const ui_key_t K_NONE = { NULL, UK_NORMAL, -1 };

static void render_intro(void)
{
  gfx_rect(4, 18, UI_W - 8, 22, GFX_BLACK);
  ui_text_center(22, "BACKUP WORDS", UF_14B, GFX_BLACK);
  static const char *const t[] = { "six words open your", "backup files. the", "computer never sees",
                                   "them.", "", "write them on paper", "and keep it safe." };
  int y = 46;
  for (unsigned i = 0; i < sizeof(t) / sizeof(t[0]); i++, y += 13) ui_text(UI_MARGIN, y, t[i], UF_12, GFX_BLACK);
  if (b.replace) {
    y += 4;
    ui_hline_dotted(UI_MARGIN, y, UI_W - 2 * UI_MARGIN);
    static const char *const r[] = { "new words replace", "the old ones: old", "backups still need",
                                     "the old words." };
    y += 6;
    for (unsigned i = 0; i < sizeof(r) / sizeof(r[0]); i++, y += 13) ui_text(UI_MARGIN, y, r[i], UF_12, GFX_BLACK);
  }
  ui_key_t k[5] = { K_NONE, K_NONE, K_NONE, { "BACK", UK_NORMAL, -1 }, { "SHOW", UK_PRIMARY, -1 } };
  ui_softkeys(k);
}

static void render_show(void)
{
  char w[BACKUP_WORDS][WORDLIST_MAXLEN + 1u];
  (void)wordlist_get_many(b.idx, BACKUP_WORDS, w);
  ui_text(UI_MARGIN, 20, b.wrong ? "wrong, try again:" : "write them down:", UF_12, GFX_BLACK);
  for (unsigned i = 0; i < BACKUP_WORDS; i++) {
    char s[16];
    snprintf(s, sizeof(s), "%u", i + 1u);
    int y = 38 + (int)i * 26;
    ui_text(UI_MARGIN, y + 3, s, UF_12, GFX_BLACK);
    ui_text(20, y, w[i], UF_20B, GFX_BLACK);
  }
  crypto_wipe(w, sizeof(w));
  ui_hline_dotted(UI_MARGIN, 198, UI_W - 2 * UI_MARGIN);
  ui_text(UI_MARGIN, 204, "next: the device", UF_12, GFX_BLACK);
  ui_text(UI_MARGIN, 217, "asks for two words", UF_12, GFX_BLACK);
  ui_key_t k[5] = { K_NONE, K_NONE, K_NONE, { "CANCEL", UK_NORMAL, -1 }, { "DONE", UK_PRIMARY, -1 } };
  ui_softkeys(k);
}

static void render_quiz(void)
{
  char w[4][WORDLIST_MAXLEN + 1u];
  (void)wordlist_get_many(b.choice, 4, w);
  char s[24];
  snprintf(s, sizeof(s), "WORD %u?", b.pos[b.round] + 1u);
  gfx_rect(4, 18, UI_W - 8, 22, GFX_BLACK);
  ui_text_center(22, s, UF_14B, GFX_BLACK);
  snprintf(s, sizeof(s), "check %u of %u", b.round + 1u, QUIZ_ROUNDS);
  ui_text(UI_MARGIN, 46, s, UF_12, GFX_BLACK);
  static const uint8_t button_of_quad[4] = { 1, 4, 2, 3 };
  ui_key_t k[5] = { K_NONE, K_NONE, K_NONE, K_NONE, K_NONE };
  for (int q = 0; q < 4; q++) {
    int y = 70 + q * 32;
    ui_quad_icon(UI_MARGIN, y + 5, q, GFX_BLACK);
    ui_text(18, y, w[q], UF_20B, GFX_BLACK);
    memcpy(b.label[q], w[q], 6);
    b.label[q][6] = '\0';
    uint8_t btn = button_of_quad[q];
    k[btn].label = b.label[q];
    k[btn].quad = (int8_t)q;
  }
  crypto_wipe(w, sizeof(w));
  ui_softkeys(k);
}

static void render_save(void)
{
  ui_text_center(90, "saving the key", UF_14B, GFX_BLACK);
  ui_progress(UI_MARGIN + 8, 116, UI_W - 2 * UI_MARGIN - 16, 12, 20, b.shown / 5);
  ui_text_center(140, "a few seconds", UF_12, GFX_BLACK);
  ui_key_t k[5] = { K_NONE, K_NONE, K_NONE, K_NONE, K_NONE };
  ui_softkeys(k);
}

void ui_backup_render(bool full)
{
  (void)full;
  ui_status_bar("backup", "words", ui_is_geek());
  switch (b.phase) {
    case BK_INTRO: render_intro(); break;
    case BK_SHOW:  render_show();  break;
    case BK_QUIZ:  render_quiz();  break;
    default:       render_save();  break;
  }
}

void ui_backup_event(const button_evt_t *e)
{
  if (vault_key() == NULL) {
    leave();
    return;
  }
  if (e->type != BTN_EVT_SHORT) return;
  switch (b.phase) {
    case BK_INTRO:
      if (e->button == 3) {
        leave();
      } else if (e->button == 4) {
        if (!backup_words_new(b.idx)) {
          ui_backup_wipe();
          ui_message("backup", "random generator", "FAILED", "", UI_MENU, 0);
          return;
        }
        b.phase = BK_SHOW;
        ui_redraw();
      }
      break;
    case BK_SHOW:
      if (e->button == 3) {
        leave();
      } else if (e->button == 4) {
        if (!start_quiz()) {
          leave();
          return;
        }
        b.phase = BK_QUIZ;
        ui_redraw();
      }
      break;
    case BK_QUIZ:
      if (ui_button_quad(e->button) != b.right) {
        b.wrong = true;
        b.phase = BK_SHOW;
      } else if (++b.round < QUIZ_ROUNDS) {
        if (!make_quiz()) {
          leave();
          return;
        }
      } else {
        bool ok = backup_setup_start(b.idx);
        crypto_wipe(b.idx, sizeof(b.idx));
        crypto_wipe(b.choice, sizeof(b.choice));
        if (!ok) {
          ui_backup_wipe();
          ui_message("backup", "could not start", "", "", UI_MENU, 0);
          return;
        }
        b.phase = BK_SAVE;
        b.shown = 0;
      }
      ui_redraw();
      break;
    default:
      break;
  }
}

/* Main loop: the key derivation, a slice at a time. */
void ui_backup_tick(void)
{
  if (ui_current() != UI_BACKUP || b.phase != BK_SAVE) return;
  int k = backup_kdf_step(25);
  if (k == 0) {
    uint8_t pc = backup_kdf_percent();
    if (pc >= b.shown + 25u) {
      b.shown = pc;
      ui_redraw();
    }
    return;
  }
  backup_result_t r = (k > 0) ? backup_key_store() : BACKUP_ERR_VAULT;
  crypto_wipe(&b, sizeof(b));
  if (r == BACKUP_OK) {
    if (ui_is_geek()) {
      ui_message_still(IVG_VIX_FOXFIRE, "backup", "words saved.", "make a backup in", "the desktop app", UI_MENU, 0);
    } else {
      ui_message("backup", "words saved.", "make a backup in", "the desktop app", UI_MENU, 0);
    }
  } else {
    ui_message("backup", "saving FAILED", backup_result_name(r), "", UI_MENU, 0);
  }
  if (r != BACKUP_OK || !ui_is_geek()) ui_go_clean(UI_MESSAGE);   /* fast B/W cleanup: no ghost of the words */
                                                                   /* (the fox-fire's FULL refresh clears them too) */
}
