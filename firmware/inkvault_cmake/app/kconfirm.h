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
 * The kernel also writes what is armed onto the panel itself (kband.c): a black band with two
 * lines at the top of every frame refreshed while something is armed, built from the operation
 * and its value (entry title, clock value, setting), not from what the application draws. A hold
 * counts only once that band is on the panel (the refresh that carried it has finished), so the
 * owner sees the kernel's own words before confirming. What remains is in docs/HARDENING.md,
 * section 10. */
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
  KC_OP_RESTORE,      /* arg 0: write the records of a backup (replace all), 1: merge (add the new ones) */
  KC_OP_PIV,          /* arg 0: smart-card signature, new key, PIN reset */
  KC_OP_SETTINGS,     /* arg: kconfirm_settings_arg() of the new values: a weaker auto-lock or usb lock */
  KC_OP_FIDO,         /* arg: the security-key request number (fido_auth.h) */
  KC_OP_BOOTUPD,      /* arg: bootupd_arg(), from the staged bootloader's image hash (bootupd.h) */
  KC_OP_COUNT
} kc_op_t;

#define KCONFIRM_HOLD_MS   500u       /* the UI's long press is 700 ms */
#define KCONFIRM_ARM_MS    65000u     /* an armed screen waits this long at most (the link asks for 60 s) */
#define KCONFIRM_GRANT_MS  180000u    /* a hold is valid this long (PIN entry and a full refresh fit) */
#define KCONFIRM_SHOWN_MS  30u        /* the band's refresh started at least this long ago, BUSY low again */
#define KCONFIRM_LINE      16u        /* characters per band line (128 pixels, 8x16 font) */
#define KCONFIRM_TIME_FREE_S  300u    /* clock changes without a hold: this much in total since boot or a
                                       * confirmed change (the same rule as the link, link_vault.c) */

/* Start-up (privileged): lock the button pins' configuration. */
void kconfirm_init(void);
/* SysTick interrupt, every millisecond. */
void kconfirm_tick(void);

/* Kernel calls (kapi.h). */
void kconfirm_arm(uint32_t op, uint32_t arg);
void kconfirm_cancel(void);
/* bit 0 armed, bit 1 granted (held), bit 2 the button pins are locked, bit 3 the band is on the panel,
 * bits 8..15 the armed operation */
uint32_t kconfirm_status(void);
/* Set the clock for the application: free within the budget above (or before a vault or a set
 * clock exists), otherwise only the value a KC_OP_TIME hold confirmed (+ the time since, 2 s slack). */
bool rtc_clock_set_app(uint32_t unix_s);
/* Development builds only (kapi.h): the console's emulated buttons, and a grant for console commands. */
void kconfirm_virtual(uint32_t mask);
void kconfirm_grant_dev(uint32_t op, uint32_t arg);

/* The value KC_OP_SETTINGS binds to: auto-lock seconds (0 = off) and the usb lock; bit 17 computer text on
 * (settings_guard_arg() builds the whole value from the stored words). */
static inline uint32_t kconfirm_settings_arg(uint32_t autolock_s, bool usb_lock)
{
  return (autolock_s & 0xFFFFu) | (usb_lock ? 1u << 16 : 0u);
}

/* Kernel side (kband.c): the two band lines and the arming they belong to, if armed. */
bool kconfirm_band(char l1[KCONFIRM_LINE + 1u], char l2[KCONFIRM_LINE + 1u], uint32_t *seq);
/* Kernel side (kband.c): a refresh with the band of arming `seq` was started. */
void kconfirm_band_sent(uint32_t seq);
/* Kernel side (kconfirm_text.c): the band text of an operation. */
void kconfirm_describe(uint32_t op, uint32_t arg, char l1[KCONFIRM_LINE + 1u], char l2[KCONFIRM_LINE + 1u]);

/* Kernel side: use the grant for (op, arg) once. */
bool kconfirm_take(kc_op_t op, uint32_t arg);
/* A KC_OP_RESTORE hold with this arg (0 replace, 1 merge) happened since the last kconfirm_restore_reset()
 * (a restore spans many calls). */
bool kconfirm_restore_ok(uint32_t arg);
void kconfirm_restore_reset(void);

/* Written by a debugger only (firmware/tools/swd_buttons.py): emulated buttons, bit n-1 = Bn. */
extern volatile uint8_t kconfirm_dbg_mask;

#endif
