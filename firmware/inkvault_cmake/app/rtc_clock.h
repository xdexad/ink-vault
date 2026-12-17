/* Real-time clock on the LSE crystal (32.768 kHz), kept as UTC.
 *
 * The RTC lives in the backup domain: it keeps running across MCU resets
 * (and in Standby / on VBAT), so it is configured only when it is not
 * running yet. The generated mx_rtc_init() is called only in that case,
 * because it enters init mode and would stop the calendar.
 *
 * The calendar runs in BCD mode (years 2000..2099); this module converts
 * to and from Unix time (seconds since 1970-01-01 UTC) for TOTP.
 * Reads bypass the shadow registers and are repeated until two reads agree
 * (errata ES0677 RTC3_ES_14). */
#ifndef RTC_CLOCK_H
#define RTC_CLOCK_H

#include <stdbool.h>
#include <stdint.h>

typedef enum {
  RTC_CLOCK_KEPT = 0,     /* RTC was already running, time preserved */
  RTC_CLOCK_STARTED,      /* RTC configured now, time not set yet */
  RTC_CLOCK_ERROR,
} rtc_clock_start_t;

typedef struct {
  uint16_t year;   /* 2000..2099 */
  uint8_t month;   /* 1..12 */
  uint8_t day;     /* 1..31 */
  uint8_t hour;    /* 0..23 */
  uint8_t min;
  uint8_t sec;
} rtc_datetime_t;

/* Call once after mx_system_init(). */
rtc_clock_start_t rtc_clock_init(void);
/* True once the calendar has been set (survives MCU resets). */
bool rtc_clock_is_set(void);
/* Current time; returns false if the calendar is not set. ms may be NULL. */
bool rtc_clock_get_unix(uint32_t *unix_s, uint16_t *ms);
bool rtc_clock_get(rtc_datetime_t *dt);
/* Set the calendar. Valid range 2000-01-01 .. 2099-12-31. */
bool rtc_clock_set_unix(uint32_t unix_s);

/* Smooth calibration (RTC_CALR, kept in the RTC domain), in hundredths of a ppm:
 * positive = the clock runs faster. Range about -487.00 .. +488.28 ppm, step 0.95 ppm. */
int32_t rtc_clock_cal_get(void);
bool rtc_clock_cal_set(int32_t centi_ppm);
/* Wake-up timer (1 Hz): fires once after `seconds` (1..65536), also wakes from Standby.
 * rtc_clock_init() stops it again at the next start. */
bool rtc_clock_wakeup_after(uint32_t seconds);
/* Wake-up timer in milliseconds (1..30000, 2048 Hz steps), for Stop mode (power.h); cancel after the wake-up. */
bool rtc_clock_wakeup_ms(uint32_t ms);
void rtc_clock_wakeup_cancel(void);
/* Milliseconds since midnight of the RTC calendar (set or not), to time a Stop. */
uint32_t rtc_clock_day_ms(void);
/* This start was a wake-up by the timer. */
bool rtc_clock_woke_by_timer(void);

/* Conversions (UTC, proleptic Gregorian). */
uint32_t rtc_datetime_to_unix(const rtc_datetime_t *dt);
void rtc_unix_to_datetime(uint32_t unix_s, rtc_datetime_t *dt);

#endif /* RTC_CLOCK_H */
