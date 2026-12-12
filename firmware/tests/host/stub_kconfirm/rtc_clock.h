#ifndef RTC_CLOCK_H
#define RTC_CLOCK_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
bool rtc_clock_get_unix(uint32_t *unix_s, uint16_t *ms);
bool rtc_clock_set_unix(uint32_t unix_s);
#endif
