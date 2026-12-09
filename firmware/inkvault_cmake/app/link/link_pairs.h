/* Paired computers (link v5): the pair key of each computer whose pairing
 * the owner confirmed (6-digit code + B4), kept in one encrypted device
 * record of the vault (VLOG_ID_PAIR). With it a computer resumes the
 * encrypted link after an unlock without a new confirmation (PAIR_RESUME).
 * Never in a backup; a vault wipe or "forget" on the device removes them. */
#ifndef LINK_PAIRS_H
#define LINK_PAIRS_H

#include <stdbool.h>
#include <stdint.h>

#define LINK_PAIRS_MAX    4u
#define LINK_PAIR_KEY_LEN 32u
#define LINK_PAIR_ID_LEN  8u     /* SHA-256("IV-PAIR-ID" || key)[0..7], sent in plain by the computer */

typedef struct {
  uint8_t id[LINK_PAIR_ID_LEN];
  uint32_t created;              /* unix time of the pairing (0 = clock not set) */
} link_pair_info_t;

/* At least one computer is paired (works while locked: record metadata only). */
bool link_pairs_known(void);
/* The paired computers, newest first (vault unlocked). Returns the count. */
uint8_t link_pairs_list(link_pair_info_t out[LINK_PAIRS_MAX]);
/* Remember a confirmed pairing; the oldest is replaced when all slots are used. */
bool link_pairs_add(const uint8_t key[LINK_PAIR_KEY_LEN], uint32_t now);
/* The key of a paired computer by its id (constant-time compare). */
bool link_pairs_find(const uint8_t id[LINK_PAIR_ID_LEN], uint8_t key[LINK_PAIR_KEY_LEN]);
/* Forget every paired computer. */
bool link_pairs_forget(void);
/* id of a pair key */
bool link_pairs_id(const uint8_t key[LINK_PAIR_KEY_LEN], uint8_t id[LINK_PAIR_ID_LEN]);

#endif /* LINK_PAIRS_H */
