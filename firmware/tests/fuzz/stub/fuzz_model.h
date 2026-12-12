/* State shared by the fuzz harness and the stubs (fuzzing only). */
#ifndef FUZZ_MODEL_H
#define FUZZ_MODEL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define FUZZ_MAX_CHOICES 4
#define FUZZ_RX_MAX 8192

typedef struct {
  uint32_t now_ms;
  bool unlocked, usb_configured, kbd_busy, stop;
  bool port_open;                     /* the agent has the link port open (closed = agent gone) */
  int answer;                         /* next ui_link_answer(): -1 deny, 0 none, 1 allow */
  uint8_t choice;
  /* request being sent (parsed by the harness from its own frame) */
  char pending_domain[128];
  size_t pending_domain_len;
  uint8_t pending_fields;
  /* request on the screen */
  bool ask_open;
  char ask_domain[128];
  size_t ask_domain_len;
  uint8_t ask_fields, nchoices;
  char choices[FUZZ_MAX_CHOICES][64];
  /* approval */
  bool approved;
  const void *approved_entry;         /* fake_entry_t of fuzz_stubs.c */
  uint8_t budget;                     /* fields the approved request may still start */
  /* guarded typing: the value being typed, piece by piece (chunks + FILL_CONTINUE) */
  char cur[300];
  size_t cur_len;
  bool cur_secret;
  uint8_t fields_done, fields_total;  /* of the approved request */
  bool submit_used;
  uint32_t chunks, submits;
  /* bytes to the device */
  uint8_t rx[FUZZ_RX_MAX];
  size_t rx_len, rx_pos;
  /* statistics */
  uint32_t typed, asks, dfu_entered;
  bool dfu_pending, dfu_go;
  bool pair_pending, pair_go;         /* encrypted link: "PAIR COMPUTER?" on the screen / confirmed by the owner */
  uint8_t vault_outcome;
  /* flow grant */
  uint8_t flow_max, flow_step;        /* announced by ui_link_flow / ui_link_fill_step (0 = ordinary fill) */
  uint32_t flow_mask, step_sent_mask; /* fields of the accepted step / of the FILL_STEP just sent */
  uint8_t field_sent;                 /* index of the FILL_FIELD just sent */
  uint32_t flow_steps, flow_refused, moved;
  /* audit log / change password */
  uint8_t pending_kind, ask_kind;     /* plan kind of the request being sent / on the screen */
  bool np_shown;                      /* "NEW PASSWORD — did the site take it?" on the screen */
  int np_answer;                      /* next ui_link_newpw_answer(): 1 yes, -1 no, -2 screen gone, 0 none */
  bool np_yes;                        /* the owner said yes to the screen that is closing */
  uint32_t audits, np_generated, np_saved, np_kept;              /* what link_vault's POLL answers after its request ended (0 OK, 4, 12) */           /* "UPDATE FIRMWARE?" on the screen / allowed by the owner */
  uint32_t dfu_approved;              /* approvals handed to link.c (link_vault_take_dfu) */
  uint8_t last_fill_id;
} fuzz_model_t;

extern fuzz_model_t fm;
void fuzz_fail(const char *what);
void fuzz_on_device_output(const uint8_t *buf, size_t len);
bool fuzz_link_paired(void);             /* fuzz_link.c: the device's session state */
void fuzz_vault_reset(void);
void fuzz_no_secret(const void *p, size_t n, const char *where);         /* no "PW-" marker, no card number */
void fuzz_no_card_number(const void *p, size_t n, const char *where);   /* 8 digits of the test card */             /* stub/fuzz_stubs.c: password changes back to the start */

#endif /* FUZZ_MODEL_H */
