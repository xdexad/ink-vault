/* Word picker: the six backup words entered with the four buttons.
 *
 * The EFF list is sorted, so a word is found by narrowing a range of the
 * list: the range is cut into four alphabetical parts, one per button, and
 * the owner presses the button whose part holds the word (about seven
 * presses per word, 7776 = 4^6.5). Each part shows its first and last word;
 * the soft keys show the first one. Hold B1 to undo a step, hold B2 to
 * cancel. Chosen words are not shown again, only how many are done. */
#include <string.h>

#include "backup.h"
#include "crypto.h"
#include "ui_internal.h"
#include "wordlist.h"
#include "secret_ram.h"

#define DEPTH_MAX 8u

static struct {
  uint16_t lo, hi;                     /* current range [lo, hi) */
  uint16_t stack[DEPTH_MAX][2];
  uint8_t depth;
  uint8_t word;                        /* words done */
  uint16_t idx[BACKUP_WORDS];
  char label[4][7];                    /* soft keys (first letters) */
} w SECRET_RAM_APP;

void ui_words_reset(void)
{
  crypto_wipe(&w, sizeof(w));
  w.hi = BACKUP_WORD_COUNT;
}

void ui_words_take(uint16_t idx[BACKUP_WORDS])
{
  memcpy(idx, w.idx, sizeof(w.idx));
  ui_words_reset();
}

uint8_t ui_words_done(void) { return w.word; }

/* Part q of the current range. */
static void part(int q, uint16_t *a, uint16_t *b)
{
  uint32_t n = (uint32_t)(w.hi - w.lo);
  *a = (uint16_t)(w.lo + n * (uint32_t)q / 4u);
  *b = (uint16_t)(w.lo + n * (uint32_t)(q + 1) / 4u);
}

/* Draws the four parts from y down (rows of 34 px) and fills keys[1..4]. */
void ui_words_render(int y, ui_key_t keys[5])
{
  uint16_t ix[8];
  char words[8][WORDLIST_MAXLEN + 1u];
  uint16_t a[4], b[4];
  for (int q = 0; q < 4; q++) {
    part(q, &a[q], &b[q]);
    ix[2 * q] = a[q];
    ix[2 * q + 1] = (uint16_t)(b[q] > a[q] ? b[q] - 1u : a[q]);
  }
  (void)wordlist_get_many(ix, 8, words);
  static const uint8_t button_of_quad[4] = { 1, 4, 2, 3 };
  for (int q = 0; q < 4; q++) {
    int yy = y + q * 34;
    uint8_t btn = button_of_quad[q];
    keys[btn].style = UK_NORMAL;
    keys[btn].quad = (int8_t)q;
    if (b[q] <= a[q]) {                               /* fewer than four words left */
      keys[btn].label = NULL;
      continue;
    }
    ui_quad_icon(UI_MARGIN, yy + 3, q, GFX_BLACK);
    if (b[q] - a[q] == 1u) {
      ui_text(18, yy + 2, words[2 * q], UF_16B, GFX_BLACK);
    } else {
      ui_text(18, yy, words[2 * q], UF_14B, GFX_BLACK);
      char l[WORDLIST_MAXLEN + 4u];
      l[0] = '.';
      l[1] = '.';
      l[2] = ' ';
      memcpy(&l[3], words[2 * q + 1], WORDLIST_MAXLEN + 1u);
      ui_text(18, yy + 16, l, UF_12, GFX_BLACK);
    }
    memcpy(w.label[q], words[2 * q], 6);
    w.label[q][6] = '\0';
    keys[btn].label = w.label[q];
  }
  crypto_wipe(words, sizeof(words));
}

/* 0 = go on, 1 = six words entered, -1 = cancelled. */
int ui_words_event(const button_evt_t *e)
{
  if (e->type == BTN_EVT_LONG && e->button == 2) return -1;
  if (e->type == BTN_EVT_LONG && e->button == 1) {     /* undo one step */
    if (w.depth > 0u) {
      w.depth--;
      w.lo = w.stack[w.depth][0];
      w.hi = w.stack[w.depth][1];
    } else if (w.word > 0u) {
      w.word--;
      w.idx[w.word] = 0;
    }
    ui_redraw();
    return 0;
  }
  if (e->type != BTN_EVT_SHORT) return 0;
  uint16_t a, b;
  part(ui_button_quad(e->button), &a, &b);
  if (b <= a) return 0;
  if (b - a == 1u) {
    w.idx[w.word++] = a;
    w.lo = 0;
    w.hi = BACKUP_WORD_COUNT;
    w.depth = 0;
    if (w.word == BACKUP_WORDS) return 1;
  } else if (w.depth < DEPTH_MAX) {
    w.stack[w.depth][0] = w.lo;
    w.stack[w.depth][1] = w.hi;
    w.depth++;
    w.lo = a;
    w.hi = b;
  }
  ui_redraw();
  return 0;
}
