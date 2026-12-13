/* Host stand-in for app/kconfirm.h: no kernel on the PC, every confirmation is granted. */
#ifndef KCONFIRM_H
#define KCONFIRM_H
#include <stdbool.h>
#include <stdint.h>
typedef enum { KC_OP_NONE = 0, KC_OP_DFU, KC_OP_TIME, KC_OP_PAIR, KC_OP_DELETE, KC_OP_CHANGE, KC_OP_RESTORE, KC_OP_PIV,
               KC_OP_SETTINGS, KC_OP_COUNT } kc_op_t;
bool rtc_clock_set_unix(uint32_t unix_s);
static inline void kconfirm_arm(uint32_t op, uint32_t arg) { (void)op; (void)arg; }
static inline void kconfirm_cancel(void) {}
static inline uint32_t kconfirm_status(void) { return 0u; }
static inline bool rtc_clock_set_app(uint32_t unix_s) { return rtc_clock_set_unix(unix_s); }
static inline void kconfirm_virtual(uint32_t mask) { (void)mask; }
static inline void kconfirm_grant_dev(uint32_t op, uint32_t arg) { (void)op; (void)arg; }
__attribute__((weak)) bool kconfirm_stub_deny;   /* a test: the owner did not hold B4 */
static inline bool kconfirm_take(kc_op_t op, uint32_t arg) { (void)op; (void)arg; return !kconfirm_stub_deny; }
static inline uint32_t kconfirm_settings_arg(uint32_t autolock_s, bool usb_lock)
{
  return (autolock_s & 0xFFFFu) | (usb_lock ? 1u << 16 : 0u);
}
static inline bool kconfirm_restore_ok(void) { return true; }
static inline void kconfirm_restore_reset(void) {}
#endif
