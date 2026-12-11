/* Host stand-in for app/rtc_clock.h: a clock the tests set (fake_rtc_now, 0 = not set). */
#ifndef RTC_CLOCK_H
#define RTC_CLOCK_H
#include <stdbool.h>
#include <stdint.h>
extern uint32_t fake_rtc_now;
static inline bool rtc_clock_is_set(void) { return fake_rtc_now != 0u; }
static inline bool rtc_clock_get_unix(uint32_t *unix_s, uint16_t *ms)
{
  if (fake_rtc_now == 0u) return false;
  *unix_s = fake_rtc_now;
  if (ms) *ms = 0;
  return true;
}
#endif
