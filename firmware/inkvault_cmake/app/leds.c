/* Status LEDs, see leds.h. */
#include "leds.h"

#include <stdbool.h>
#include <string.h>

#include "main.h"
#include "kio.h"

#define FLASH_ON_MS   60u
#define FLASH_OFF_MS  120u

/* LD2 red PG1, LD3 blue PG2 (active low), written by the kernel (kio.h). */

/* Pattern = up to 4 segments, alternating on/off, starting with on. */
typedef struct {
  const char *name;
  uint16_t seg[4];   /* ms; unused segments = 0 */
} led_pattern_t;

static const led_pattern_t patterns[LED_MODE_COUNT] = {
  [LED_OFF]          = { "off",   { 0 } },
  [LED_ON]           = { "on",    { 0 } },
  [LED_BLINK_SLOW]   = { "slow",  { 500, 500 } },
  [LED_BLINK_FAST]   = { "fast",  { 100, 100 } },
  [LED_HEARTBEAT]    = { "beat",  { 50, 1950 } },
  [LED_DOUBLE_PULSE] = { "pulse", { 60, 140, 60, 1240 } },
};

static struct {
  led_mode_t mode;
  uint32_t t0;          /* pattern start */
  uint8_t flashes;      /* remaining overlay flashes */
  uint32_t flash_t0;
  bool on;
} leds[LED_COUNT];

static void write_led(led_id_t id, bool on)
{
  leds[id].on = on;
  kio_led((uint32_t)id, on);                           /* GPIO belongs to the kernel (kio.h) */
}

void leds_init(void)
{
  hal_gpio_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));

  /* PG1/PG2 are not configured in CubeMX2: set them up here, LEDs off. */
  HAL_RCC_GPIOG_EnableClock();
  cfg.mode = HAL_GPIO_MODE_OUTPUT;
  cfg.speed = HAL_GPIO_SPEED_FREQ_LOW;
  cfg.pull = HAL_GPIO_PULL_NO;
  cfg.output_type = HAL_GPIO_OUTPUT_PUSHPULL;
  cfg.init_state = HAL_GPIO_PIN_SET;
  (void)HAL_GPIO_Init(HAL_GPIOG, HAL_GPIO_PIN_1 | HAL_GPIO_PIN_2, &cfg);

  memset(leds, 0, sizeof(leds));
  for (int i = 0; i < (int)LED_COUNT; i++) {
    write_led((led_id_t)i, false);
  }
}

static bool pattern_level(const led_pattern_t *p, uint32_t t)
{
  uint32_t period = 0;
  for (int k = 0; k < 4; k++) {
    period += p->seg[k];
  }
  if (period == 0u) {
    return false;
  }
  t %= period;
  for (int k = 0; k < 4; k++) {
    if (t < p->seg[k]) {
      return (k & 1) == 0;
    }
    t -= p->seg[k];
  }
  return false;
}

void leds_poll(void)
{
  uint32_t now = HAL_GetTick();
  for (int i = 0; i < (int)LED_COUNT; i++) {
    bool on;
    if (leds[i].flashes > 0u) {
      uint32_t t = now - leds[i].flash_t0;
      if (t >= FLASH_ON_MS + FLASH_OFF_MS) {
        leds[i].flashes--;
        leds[i].flash_t0 += FLASH_ON_MS + FLASH_OFF_MS;
        t -= FLASH_ON_MS + FLASH_OFF_MS;
      }
      on = (leds[i].flashes > 0u) && (t < FLASH_ON_MS);
      if (leds[i].flashes == 0u) {
        leds[i].t0 = now;   /* restart the pattern after the burst */
      }
    } else if (leds[i].mode == LED_ON) {
      on = true;
    } else {
      on = pattern_level(&patterns[leds[i].mode], now - leds[i].t0);
    }
    if (on != leds[i].on) {
      write_led((led_id_t)i, on);
    }
  }
}

void leds_set(led_id_t led, led_mode_t mode)
{
  if (led >= LED_COUNT || mode >= LED_MODE_COUNT) {
    return;
  }
  leds[led].mode = mode;
  leds[led].t0 = HAL_GetTick();
}

led_mode_t leds_get(led_id_t led)
{
  return (led < LED_COUNT) ? leds[led].mode : LED_OFF;
}

bool leds_static(void)
{
  for (uint32_t i = 0; i < LED_COUNT; i++) {
    if (leds[i].flashes > 0u || (leds[i].mode != LED_OFF && leds[i].mode != LED_ON)) return false;
  }
  return true;
}

void leds_flash(led_id_t led, uint8_t count)
{
  if (led >= LED_COUNT || count == 0u) {
    return;
  }
  if (leds[led].flashes == 0u) {
    leds[led].flash_t0 = HAL_GetTick();
  }
  uint32_t total = (uint32_t)leds[led].flashes + count;
  leds[led].flashes = (uint8_t)(total > 20u ? 20u : total);
}

const char *leds_mode_name(led_mode_t mode)
{
  return (mode < LED_MODE_COUNT) ? patterns[mode].name : "?";
}

led_mode_t leds_mode_from_name(const char *name)
{
  for (int m = 0; m < (int)LED_MODE_COUNT; m++) {
    if (strcmp(name, patterns[m].name) == 0) {
      return (led_mode_t)m;
    }
  }
  return LED_MODE_COUNT;
}
