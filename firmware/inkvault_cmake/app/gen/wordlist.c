/* Constant-time lookup in the front-coded EFF wordlist (see wordlist.h and
 * tools/gen_wordlist.py for the format): the whole list is decoded on every
 * call and the wanted words are taken with masks, so neither the time nor
 * the memory access pattern depends on the indices. All words of a
 * passphrase are found in one pass. */
#include "wordlist.h"

#include <string.h>

#define WORDS32 4u                      /* 16-byte work buffer, >= MAXLEN + 1 */

typedef union { uint32_t w[WORDS32]; char c[4u * WORDS32]; } wbuf_t;

/* 0xFFFFFFFF if a == b, else 0, without a branch. */
static uint32_t ct_eq_mask(uint32_t a, uint32_t b)
{
  uint32_t d = a ^ b;
  return ((d | (0u - d)) >> 31) - 1u;
}

bool wordlist_get_many(const uint16_t *index, uint8_t n, char (*out)[WORDLIST_MAXLEN + 1u])
{
  wbuf_t cur, res[WORDLIST_MANY_MAX];
  uint32_t len_res[WORDLIST_MANY_MAX] = { 0 };
  const uint8_t *p = wordlist_eff_data;
  bool ok = n <= WORDLIST_MANY_MAX;

  if (!ok) return false;
  memset(&cur, 0, sizeof(cur));
  memset(res, 0, sizeof(res));
  for (uint32_t i = 0; i < wordlist_eff_count; i++) {
    uint32_t pre = (uint32_t)(*p >> 4), suf = (uint32_t)(*p & 0x0Fu);
    p++;
    for (uint32_t k = 0; k < suf; k++) cur.c[pre + k] = (char)*p++;
    /* bytes after the word stay from earlier words: cut off by the length */
    for (uint8_t j = 0; j < n; j++) {
      uint32_t m = ct_eq_mask(i, index[j]);
      for (uint32_t k = 0; k < WORDS32; k++) res[j].w[k] = (res[j].w[k] & ~m) | (cur.w[k] & m);
      len_res[j] = (len_res[j] & ~m) | ((pre + suf) & m);
    }
  }
  for (uint8_t j = 0; j < n; j++) {
    if (index[j] >= wordlist_eff_count) ok = false;
    memcpy(out[j], res[j].c, WORDLIST_MAXLEN + 1u);
    out[j][len_res[j]] = '\0';
  }
  memset(&cur, 0, sizeof(cur));
  memset(res, 0, sizeof(res));
  return ok;
}

uint8_t wordlist_get(uint16_t index, char out[WORDLIST_MAXLEN + 1u])
{
  char w[1][WORDLIST_MAXLEN + 1u];
  uint8_t len = 0;
  if (wordlist_get_many(&index, 1, w)) len = (uint8_t)strlen(w[0]);
  memcpy(out, w[0], len + 1u);
  memset(w, 0, sizeof(w));
  return len;
}
