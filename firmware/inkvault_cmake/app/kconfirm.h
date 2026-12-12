/* Owner confirmations seen by the kernel (privileged).
 *
 * The approval screens are drawn by the application, which also reads the buttons for the
 * user interface. A bug in the application (USB stack, link protocol) must not be able to
 * approve something on its own. So the kernel watches B4 itself: it samples the pin from the
 * SysTick interrupt (1 kHz) and locks the configuration of the four button inputs and their
 * drive pins until the next reset (GPIO LCKR; nothing persistent), so unprivileged code cannot
 * turn a pin into a fake press.
 *
 * When the application shows an approval screen it arms the kernel with the operation and the
 * value it binds to (entry id, clock value). A B4 hold of KCONFIRM_HOLD_MS that starts after
 * arming grants exactly that operation once, for KCONFIRM_GRANT_MS. The kernel functions that
 * change something lasting check the grant when the application calls them:
 *   firmware update mode, a large clock change, pairing a new computer, deleting or changing a
 *   stored entry, restoring a backup, smart-card operations.
 * Kernel-internal callers are not affected (kernel_serving()).
 *
 * What it does not do: the screen text is still application code, so a broken application could
 * show one request and arm another (see docs/HARDENING.md, section 10). */
#ifndef KCONFIRM_H
#define KCONFIRM_H

#include <stdbool.h>
#include <stdint.h>

typedef enum {
  KC_OP_NONE = 0,
  KC_OP_DFU,          /* arg 0: restart into the USB bootloader */
  KC_OP_TIME,         /* arg: the clock value shown (unix UTC); it advances with the time since arming */
  KC_OP_PAIR,         /* arg 0: store a new paired computer */
  KC_OP_DELETE,       /* arg: entry id */
  KC_OP_CHANGE,       /* arg: entry id (an existing entry's fields) */
  KC_OP_RESTORE,      /* arg 0: write the records of a backup */
  KC_OP_PIV,          /* arg 0: smart-card signature, new key, PIN reset */
  KC_OP_COUNT
} kc_op_t;

#define KCONFIRM_HOLD_MS   500u       /* the UI's long press is 700 ms */
#define KCONFIRM_ARM_MS    65000u     /* an armed screen waits this long at most (the link asks for 60 s) */
#define KCONFIRM_GRANT_MS  180000u    /* a hold is valid this long (PIN entry and a full refresh fit) */
#define KCONFIRM_TIME_FREE_S  300u    /* clock changes without a hold: this much in total since boot or a
                                       * confirmed change (the same rule as the link, link_vault.c) */

/* Start-up (privileged): lock the button pins' configuration. */
void kconfirm_init(void);
/* SysTick interrupt, every millisecond. */
void kconfirm_tick(void);

/* Kernel calls (kapi.h). */
void kconfirm_arm(uint32_t op, uint32_t arg);
void kconfirm_cancel(void);
/* bit 0 armed, bit 1 granted (held), bit 2 the button pins are locked, bits 8..15 the armed operation */
uint32_t kconfirm_status(void);
/* Set the clock for the application: free within the budget above (or before a vault or a set
 * clock exists), otherwise only the value a KC_OP_TIME hold confirmed (+ the time since, 2 s slack). */
bool rtc_clock_set_app(uint32_t unix_s);
/* Development builds only (kapi.h): the console's emulated buttons, and a grant for console commands. */
void kconfirm_virtual(uint32_t mask);
void kconfirm_grant_dev(uint32_t op, uint32_t arg);

/* Kernel side: use the grant for (op, arg) once. */
bool kconfirm_take(kc_op_t op, uint32_t arg);
/* A KC_OP_RESTORE hold happened since the last kconfirm_restore_reset() (a restore spans many calls). */
bool kconfirm_restore_ok(void);
void kconfirm_restore_reset(void);

/* Written by a debugger only (firmware/tools/swd_buttons.py): emulated buttons, bit n-1 = Bn. */
extern volatile uint8_t kconfirm_dbg_mask;

#endif
