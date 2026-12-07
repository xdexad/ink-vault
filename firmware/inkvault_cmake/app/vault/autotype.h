/* Manual typing: what the device can type for an entry without any host
 * software — the action list of the manual_type screen and the text of each
 * action. Shared by the UI (ui_vault.c) and the console (`entry type`).
 * The composed text holds secrets: callers queue it on the USB keyboard and
 * wipe it at once; it is never printed or drawn. */
#ifndef AUTOTYPE_H
#define AUTOTYPE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum {
  AT_LOGIN = 0,     /* user TAB password ENTER */
  AT_USER,
  AT_PASS,
  AT_CODE,          /* current TOTP code */
  AT_FULL_NAME,     /* identity: full name, or given + " " + family */
  AT_ADDRESS,       /* identity: street TAB city TAB postal code TAB country */
  AT_FIELD,         /* identity: one field (tag) */
} autotype_kind_t;

typedef struct {
  uint8_t kind;     /* autotype_kind_t */
  uint8_t tag;      /* AT_FIELD: identity field tag */
} autotype_action_t;

#define AUTOTYPE_MAX_ACTIONS 14u
#define AUTOTYPE_TEXT_MAX    255u   /* fits the keyboard queue */

/* Actions offered for an entry (only those with a value): password entries
 * login / user / password / 2FA, TOTP entries 2FA, identity profiles full
 * name / address / single fields. Returns the count. */
uint8_t autotype_actions(uint16_t id, autotype_action_t *out, uint8_t max);
/* Label for the screen and the console ("user Tab pass Enter", "2FA code", ...). */
const char *autotype_label(const autotype_action_t *a);
/* Compose the text of an action into out (not NUL-terminated); unix_s for
 * AT_CODE (valid = clock set). false: nothing to type / too long / error. */
bool autotype_text(uint16_t id, const autotype_action_t *a, uint32_t unix_s, bool valid, char *out, size_t max,
                   size_t *len);

#endif /* AUTOTYPE_H */
