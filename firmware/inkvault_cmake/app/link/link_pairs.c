/* Paired computers, see link_pairs.h.
 *
 * Record (plaintext inside the encrypted vault record):
 *   u8 version (1), u8 count, then count slots of
 *   id[8], key[32], created u32 (little endian)   -- newest first */
#include "link_pairs.h"

#include <string.h>

#include "crypto.h"
#include "vlog.h"

#define REC_VER    1u
#define SLOT_LEN   (LINK_PAIR_ID_LEN + LINK_PAIR_KEY_LEN + 4u)
#define REC_LEN    (2u + LINK_PAIRS_MAX * SLOT_LEN)

typedef struct {
  uint8_t n;
  uint8_t id[LINK_PAIRS_MAX][LINK_PAIR_ID_LEN];
  uint8_t key[LINK_PAIRS_MAX][LINK_PAIR_KEY_LEN];
  uint32_t created[LINK_PAIRS_MAX];
} table_t;

static bool load(table_t *t)
{
  uint8_t b[REC_LEN];
  uint16_t len = 0;
  memset(t, 0, sizeof(*t));
  if (!vlog_dev_exists(VLOG_ID_PAIR)) return true;             /* none yet */
  if (vlog_dev_get(VLOG_ID_PAIR, b, sizeof(b), &len) != VLOG_OK) return false;
  bool ok = len >= 2u && b[0] == REC_VER && b[1] <= LINK_PAIRS_MAX && len == 2u + b[1] * SLOT_LEN;
  if (ok) {
    t->n = b[1];
    for (uint8_t i = 0; i < t->n; i++) {
      const uint8_t *s = &b[2u + i * SLOT_LEN];
      memcpy(t->id[i], s, LINK_PAIR_ID_LEN);
      memcpy(t->key[i], s + LINK_PAIR_ID_LEN, LINK_PAIR_KEY_LEN);
      const uint8_t *c = s + LINK_PAIR_ID_LEN + LINK_PAIR_KEY_LEN;
      t->created[i] = (uint32_t)c[0] | ((uint32_t)c[1] << 8) | ((uint32_t)c[2] << 16) | ((uint32_t)c[3] << 24);
    }
  }
  crypto_wipe(b, sizeof(b));
  return ok;
}

static bool store(const table_t *t)
{
  uint8_t b[REC_LEN];
  b[0] = REC_VER;
  b[1] = t->n;
  for (uint8_t i = 0; i < t->n; i++) {
    uint8_t *s = &b[2u + i * SLOT_LEN];
    memcpy(s, t->id[i], LINK_PAIR_ID_LEN);
    memcpy(s + LINK_PAIR_ID_LEN, t->key[i], LINK_PAIR_KEY_LEN);
    uint8_t *c = s + LINK_PAIR_ID_LEN + LINK_PAIR_KEY_LEN;
    c[0] = (uint8_t)t->created[i]; c[1] = (uint8_t)(t->created[i] >> 8);
    c[2] = (uint8_t)(t->created[i] >> 16); c[3] = (uint8_t)(t->created[i] >> 24);
  }
  bool ok = vlog_dev_put(VLOG_ID_PAIR, b, (uint16_t)(2u + t->n * SLOT_LEN)) == VLOG_OK;
  crypto_wipe(b, sizeof(b));
  return ok;
}

bool link_pairs_id(const uint8_t key[LINK_PAIR_KEY_LEN], uint8_t id[LINK_PAIR_ID_LEN])
{
  static const char tag[] = "IV-PAIR-ID";
  uint8_t buf[sizeof(tag) - 1u + LINK_PAIR_KEY_LEN], h[CRYPTO_SHA256_LEN];
  memcpy(buf, tag, sizeof(tag) - 1u);
  memcpy(buf + sizeof(tag) - 1u, key, LINK_PAIR_KEY_LEN);
  bool ok = crypto_sha256(buf, sizeof(buf), h);
  memcpy(id, h, LINK_PAIR_ID_LEN);
  crypto_wipe(buf, sizeof(buf));
  return ok;
}

bool link_pairs_known(void)
{
  return vlog_dev_exists(VLOG_ID_PAIR);
}

uint8_t link_pairs_list(link_pair_info_t out[LINK_PAIRS_MAX])
{
  table_t t;
  uint8_t n = 0;
  if (load(&t)) {
    for (n = 0; n < t.n; n++) {
      memcpy(out[n].id, t.id[n], LINK_PAIR_ID_LEN);
      out[n].created = t.created[n];
    }
  }
  crypto_wipe(&t, sizeof(t));
  return n;
}

bool link_pairs_add(const uint8_t key[LINK_PAIR_KEY_LEN], uint32_t now)
{
  table_t t, u;
  uint8_t id[LINK_PAIR_ID_LEN];
  if (!link_pairs_id(key, id)) return false;
  if (!load(&t)) memset(&t, 0, sizeof(t));                    /* a damaged record is replaced */
  memset(&u, 0, sizeof(u));
  memcpy(u.id[0], id, LINK_PAIR_ID_LEN);                        /* newest first */
  memcpy(u.key[0], key, LINK_PAIR_KEY_LEN);
  u.created[0] = now;
  u.n = 1;
  for (uint8_t i = 0; i < t.n && u.n < LINK_PAIRS_MAX; i++) {
    if (memcmp(t.id[i], id, LINK_PAIR_ID_LEN) == 0) continue;   /* same computer again */
    memcpy(u.id[u.n], t.id[i], LINK_PAIR_ID_LEN);
    memcpy(u.key[u.n], t.key[i], LINK_PAIR_KEY_LEN);
    u.created[u.n] = t.created[i];
    u.n++;
  }
  bool ok = store(&u);
  crypto_wipe(&t, sizeof(t));
  crypto_wipe(&u, sizeof(u));
  return ok;
}

bool link_pairs_find(const uint8_t id[LINK_PAIR_ID_LEN], uint8_t key[LINK_PAIR_KEY_LEN])
{
  table_t t;
  bool found = false;
  if (load(&t)) {
    for (uint8_t i = 0; i < t.n; i++) {
      if (crypto_equal(t.id[i], id, LINK_PAIR_ID_LEN) && !found) {
        memcpy(key, t.key[i], LINK_PAIR_KEY_LEN);
        found = true;
      }
    }
  }
  crypto_wipe(&t, sizeof(t));
  return found;
}

bool link_pairs_forget(void)
{
  if (!vlog_dev_exists(VLOG_ID_PAIR)) return true;
  return vlog_dev_delete(VLOG_ID_PAIR) == VLOG_OK;
}
