/* RTC on LSE, see rtc_clock.h. */
#include "rtc_clock.h"

#include "main.h"
#include "mx_rtc.h"

#define BCD2BIN(v)  ((uint32_t)((((v) >> 4) & 0x0Fu) * 10u + ((v) & 0x0Fu)))
#define BIN2BCD(v)  ((uint32_t)((((v) / 10u) << 4) | ((v) % 10u)))

#define UNIX_2000         946684800u   /* 2000-01-01 00:00:00 UTC */
#define UNIX_2100         4102444800u  /* 2100-01-01 00:00:00 UTC */

/* ------------------------------------------------------------------ */
/* Calendar arithmetic (days from 1970-01-01, H. Hinnant's algorithms)  */

static int32_t days_from_civil(int32_t y, uint32_t m, uint32_t d)
{
  y -= (m <= 2u) ? 1 : 0;
  const int32_t era = (y >= 0 ? y : y - 399) / 400;
  const uint32_t yoe = (uint32_t)(y - era * 400);
  const uint32_t doy = (153u * (m > 2u ? m - 3u : m + 9u) + 2u) / 5u + d - 1u;
  const uint32_t doe = yoe * 365u + yoe / 4u - yoe / 100u + doy;
  return era * 146097 + (int32_t)doe - 719468;
}

uint32_t rtc_datetime_to_unix(const rtc_datetime_t *dt)
{
  int32_t days = days_from_civil(dt->year, dt->month, dt->day);
  return (uint32_t)days * 86400u + dt->hour * 3600u + dt->min * 60u + dt->sec;
}

void rtc_unix_to_datetime(uint32_t unix_s, rtc_datetime_t *dt)
{
  uint32_t days = unix_s / 86400u;
  uint32_t rem = unix_s % 86400u;
  dt->hour = (uint8_t)(rem / 3600u);
  dt->min = (uint8_t)((rem % 3600u) / 60u);
  dt->sec = (uint8_t)(rem % 60u);

  int32_t z = (int32_t)days + 719468;
  const int32_t era = z / 146097;
  const uint32_t doe = (uint32_t)(z - era * 146097);
  const uint32_t yoe = (doe - doe / 1460u + doe / 36524u - doe / 146096u) / 365u;
  const uint32_t doy = doe - (365u * yoe + yoe / 4u - yoe / 100u);
  const uint32_t mp = (5u * doy + 2u) / 153u;
  const uint32_t d = doy - (153u * mp + 2u) / 5u + 1u;
  const uint32_t m = mp < 10u ? mp + 3u : mp - 9u;
  dt->year = (uint16_t)((int32_t)yoe + era * 400 + (m <= 2u ? 1 : 0));
  dt->month = (uint8_t)m;
  dt->day = (uint8_t)d;
}

/* ISO weekday 1 = Monday .. 7 = Sunday (RTC_DR.WDU encoding). */
static uint32_t weekday_from_unix(uint32_t unix_s)
{
  uint32_t days = unix_s / 86400u;   /* 1970-01-01 was a Thursday (4) */
  return ((days + 3u) % 7u) + 1u;
}

/* ------------------------------------------------------------------ */

static bool rtc_running(void)
{
  uint32_t rtccr = RCC->RTCCR;
  return ((rtccr & RCC_RTCCR_RTCEN) != 0u) &&
         (HAL_RCC_RTC_GetKernelClkSource() == HAL_RCC_RTC_CLK_SRC_LSE);
}

static void enable_bypass_shadow(void)
{
  (void)HAL_RTC_DisableWriteProtection();
  RTC->CR |= RTC_CR_BYPSHAD;
  (void)HAL_RTC_EnableWriteProtection();
}

static bool timer_woke;

/* A wake-up timer armed before Standby is periodic: stop it at the next start. */
static void wakeup_timer_stop(void)
{
  if ((RTC->CR & RTC_CR_WUTE) == 0u) return;
  timer_woke = (RTC->SR & RTC_SR_WUTF) != 0u;
  (void)HAL_RTC_DisableWriteProtection();
  RTC->CR &= ~(RTC_CR_WUTE | RTC_CR_WUTIE);
  RTC->SCR = RTC_SCR_CWUTF;
  (void)HAL_RTC_EnableWriteProtection();
}

rtc_clock_start_t rtc_clock_init(void)
{
  rtc_clock_start_t result = RTC_CLOCK_KEPT;

  /* Backup-domain write access (mx_rcc leaves it enabled; be explicit). */
  HAL_PWR_DisableRTCDomainWriteProtection();

  if (rtc_running() && rtc_clock_is_set()) {
    /* Only the bus clock is reset with the MCU; the calendar keeps running. */
    HAL_RCC_RTCAPB_EnableClock();
  } else {
    if (mx_rtc_init() != SYSTEM_OK) {
      return RTC_CLOCK_ERROR;
    }
    result = RTC_CLOCK_STARTED;
  }
  enable_bypass_shadow();
  wakeup_timer_stop();
  return result;
}

bool rtc_clock_woke_by_timer(void)
{
  return timer_woke;
}

static void read_regs(uint32_t *ssr, uint32_t *tr, uint32_t *dr);

/* Arms the wake-up timer: `count` periods of the clock WUCKSEL selects (1..65536). */
static bool wakeup_arm(uint32_t count, uint32_t wucksel)
{
  if (count < 1u || count > 65536u) return false;
  HAL_PWR_DisableRTCDomainWriteProtection();
  HAL_RCC_RTCAPB_EnableClock();
  if (HAL_RTC_DisableWriteProtection() != HAL_OK) return false;
  RTC->CR &= ~(RTC_CR_WUTE | RTC_CR_WUTIE);
  uint32_t t0 = HAL_GetTick();
  while ((RTC->ICSR & RTC_ICSR_WUTWF) == 0u) {
    if ((HAL_GetTick() - t0) > 100u) {
      (void)HAL_RTC_EnableWriteProtection();
      return false;
    }
  }
  RTC->WUTR = count - 1u;
  RTC->CR = (RTC->CR & ~RTC_CR_WUCKSEL_Msk) | wucksel;
  RTC->SCR = RTC_SCR_CWUTF;
  RTC->CR |= RTC_CR_WUTIE | RTC_CR_WUTE;
  (void)HAL_RTC_EnableWriteProtection();
  return true;
}

bool rtc_clock_wakeup_after(uint32_t seconds)
{
  return wakeup_arm(seconds, RTC_CR_WUCKSEL_2);          /* 10x: ck_spre (1 Hz) */
}

bool rtc_clock_wakeup_ms(uint32_t ms)
{
  if (ms < 1u || ms > 30000u) return false;
  return wakeup_arm((ms * 2048u + 999u) / 1000u, 0u);   /* 000: RTCCLK / 16 = 2048 Hz */
}

void rtc_clock_wakeup_cancel(void)
{
  (void)HAL_RTC_DisableWriteProtection();
  RTC->CR &= ~(RTC_CR_WUTE | RTC_CR_WUTIE);
  RTC->SCR = RTC_SCR_CWUTF;
  (void)HAL_RTC_EnableWriteProtection();
}

uint32_t rtc_clock_day_ms(void)
{
  uint32_t ssr, tr, dr;
  read_regs(&ssr, &tr, &dr);
  uint32_t h = BCD2BIN((tr & (RTC_TR_HT | RTC_TR_HU)) >> RTC_TR_HU_Pos);
  uint32_t m = BCD2BIN((tr & (RTC_TR_MNT | RTC_TR_MNU)) >> RTC_TR_MNU_Pos);
  uint32_t sec = BCD2BIN((tr & (RTC_TR_ST | RTC_TR_SU)) >> RTC_TR_SU_Pos);
  uint32_t prediv_s = (RTC->PRER & RTC_PRER_PREDIV_S) >> RTC_PRER_PREDIV_S_Pos;
  uint32_t ss = ssr & 0xFFFFu;
  uint32_t ms = (ss <= prediv_s) ? ((prediv_s - ss) * 1000u) / (prediv_s + 1u) : 0u;
  return ((h * 60u + m) * 60u + sec) * 1000u + ms;
}

/* CALP adds 512 pulses per 2^20 (+488.28125 ppm), each CALM step removes one (-0.95367 ppm). */
int32_t rtc_clock_cal_get(void)
{
  HAL_RCC_RTCAPB_EnableClock();
  uint32_t c = RTC->CALR;
  int64_t v = ((c & RTC_CALR_CALP) ? 48828125 : 0) - (int64_t)((c & RTC_CALR_CALM_Msk) >> RTC_CALR_CALM_Pos) * 95367;
  return (int32_t)(v >= 0 ? (v + 500) / 1000 : (v - 500) / 1000);   /* 1e-5 ppm units -> hundredths */
}

bool rtc_clock_cal_set(int32_t centi_ppm)
{
  int64_t want = (int64_t)centi_ppm * 1000;        /* 1e-5 ppm units */
  bool calp = want > 0;
  int64_t rest = (calp ? 48828125 : 0) - want;     /* to be removed with CALM */
  if (rest < 0) return false;
  int64_t calm = (rest + 95367 / 2) / 95367;
  if (calm > 511) return false;
  HAL_PWR_DisableRTCDomainWriteProtection();
  HAL_RCC_RTCAPB_EnableClock();
  if (HAL_RTC_DisableWriteProtection() != HAL_OK) return false;
  uint32_t t0 = HAL_GetTick();
  while ((RTC->ICSR & RTC_ICSR_RECALPF) != 0u) {
    if ((HAL_GetTick() - t0) > 1000u) {
      (void)HAL_RTC_EnableWriteProtection();
      return false;
    }
  }
  RTC->CALR = (calp ? RTC_CALR_CALP : 0u) | ((uint32_t)calm << RTC_CALR_CALM_Pos);   /* 32 s cycle */
  (void)HAL_RTC_EnableWriteProtection();
  return true;
}

bool rtc_clock_is_set(void)
{
  HAL_RCC_RTCAPB_EnableClock();
  return (RTC->ICSR & RTC_ICSR_INITS) != 0u;
}

/* Consistent snapshot of SSR/TR/DR with BYPSHAD = 1 (errata RTC3_ES_14). */
static void read_regs(uint32_t *ssr, uint32_t *tr, uint32_t *dr)
{
  for (int tries = 0; tries < 8; tries++) {
    uint32_t s1 = RTC->SSR, t1 = RTC->TR, d1 = RTC->DR;
    uint32_t s2 = RTC->SSR, t2 = RTC->TR, d2 = RTC->DR;
    if (t1 == t2 && d1 == d2 && s1 == s2) {
      *ssr = s1; *tr = t1; *dr = d1;
      return;
    }
  }
  *ssr = RTC->SSR; *tr = RTC->TR; *dr = RTC->DR;
}

static bool read_datetime(rtc_datetime_t *dt, uint16_t *ms)
{
  if (!rtc_clock_is_set()) {
    return false;
  }
  uint32_t ssr, tr, dr;
  read_regs(&ssr, &tr, &dr);

  dt->year = (uint16_t)(2000u + BCD2BIN((dr & (RTC_DR_YT | RTC_DR_YU)) >> RTC_DR_YU_Pos));
  dt->month = (uint8_t)BCD2BIN((dr & (RTC_DR_MT | RTC_DR_MU)) >> RTC_DR_MU_Pos);
  dt->day = (uint8_t)BCD2BIN((dr & (RTC_DR_DT | RTC_DR_DU)) >> RTC_DR_DU_Pos);
  dt->hour = (uint8_t)BCD2BIN((tr & (RTC_TR_HT | RTC_TR_HU)) >> RTC_TR_HU_Pos);
  dt->min = (uint8_t)BCD2BIN((tr & (RTC_TR_MNT | RTC_TR_MNU)) >> RTC_TR_MNU_Pos);
  dt->sec = (uint8_t)BCD2BIN((tr & (RTC_TR_ST | RTC_TR_SU)) >> RTC_TR_SU_Pos);
  if (ms != NULL) {
    uint32_t prediv_s = (RTC->PRER & RTC_PRER_PREDIV_S) >> RTC_PRER_PREDIV_S_Pos;
    uint32_t ss = ssr & 0xFFFFu;
    *ms = (ss <= prediv_s) ? (uint16_t)(((prediv_s - ss) * 1000u) / (prediv_s + 1u)) : 0u;
  }
  return true;
}

bool rtc_clock_get(rtc_datetime_t *dt)
{
  return read_datetime(dt, NULL);
}

bool rtc_clock_get_unix(uint32_t *unix_s, uint16_t *ms)
{
  rtc_datetime_t dt;
  if (!read_datetime(&dt, ms)) {
    return false;
  }
  *unix_s = rtc_datetime_to_unix(&dt);
  return true;
}

bool rtc_clock_set_unix(uint32_t unix_s)
{
  if (unix_s < UNIX_2000 || unix_s >= UNIX_2100) {
    return false;
  }
  rtc_datetime_t dt;
  rtc_unix_to_datetime(unix_s, &dt);

  hal_rtc_date_t date = {
    .wday = (hal_rtc_weekday_t)weekday_from_unix(unix_s),
    .mon = (hal_rtc_month_t)BIN2BCD(dt.month),   /* HAL writes the month field as is */
    .mday = dt.day,
    .year = dt.year - 2000u,
  };
  hal_rtc_time_t time = {
    .am_pm = HAL_RTC_TIME_FORMAT_AM_24H,
    .hour = dt.hour,
    .min = dt.min,
    .sec = dt.sec,
  };

  HAL_PWR_DisableRTCDomainWriteProtection();
  HAL_RCC_RTCAPB_EnableClock();
  if (HAL_RTC_DisableWriteProtection() != HAL_OK) {
    return false;
  }
  bool ok = (HAL_RTC_EnterInitMode() == HAL_OK) &&
            (HAL_RTC_CALENDAR_SetDateTime(&date, &time) == HAL_OK);
  ok = (HAL_RTC_ExitInitMode() == HAL_OK) && ok;
  (void)HAL_RTC_EnableWriteProtection();
  return ok;
}
