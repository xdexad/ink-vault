/* Button sampling, debounce, console emulation and gesture recogniser.
 * See buttons.h for the event semantics. */
#include "buttons.h"
#include "kconfirm.h"

#include "main.h"

#define DEBOUNCE_MS      25u
#define QUEUE_SIZE       32u   /* power of two */
#define SCRIPT_SIZE      32u   /* power of two */

/* Emulated press timing (well inside the recogniser windows). */
#define EMU_CLICK_MS     80u
#define EMU_GAP_MS       120u  /* between the two clicks of a double */
#define EMU_CHORD_LAG_MS 40u   /* second button of a chord */

typedef struct {
  hal_gpio_t port;
  uint32_t pin;
} gpio_pin_t;

/* Input side of each button; drive pins are set LOW by mx_gpio_default_init(). */
static const gpio_pin_t btn_in[BUTTON_COUNT] = {
  { HAL_GPIOH, HAL_GPIO_PIN_5 },   /* BTN1 */
  { HAL_GPIOA, HAL_GPIO_PIN_4 },   /* BTN2 */
  { HAL_GPIOB, HAL_GPIO_PIN_3 },   /* BTN3 */
  { HAL_GPIOA, HAL_GPIO_PIN_0 },   /* BTN4 */
};

typedef enum {
  G_IDLE = 0,
  G_PRESSED,      /* down, before LONG */
  G_HELD,         /* LONG sent, still down */
  G_WAIT_DOUBLE,  /* released after a click, waiting for a second one */
  G_CONSUMED,     /* part of a chord: silent until released */
} gesture_state_t;

/* Debounce (physical) */
static bool stable[BUTTON_COUNT];
static bool last_raw[BUTTON_COUNT];
static uint32_t last_change_ms[BUTTON_COUNT];

/* Recogniser */
static bool level[BUTTON_COUNT];          /* logical level seen by the recogniser */
static bool from_virtual[BUTTON_COUNT];   /* current press came from the emulation */
static gesture_state_t gst[BUTTON_COUNT];
static bool second_click[BUTTON_COUNT];
static uint32_t t_down[BUTTON_COUNT];
static uint32_t t_up[BUTTON_COUNT];
static uint32_t t_repeat[BUTTON_COUNT];

static buttons_timing_t timing = { .long_ms = 700u, .double_ms = 300u, .repeat_ms = 250u };
static uint8_t double_mask = BUTTON_MASK_ALL;

/* Event queue */
static button_evt_t queue[QUEUE_SIZE];
static uint32_t q_head, q_tail;
static uint32_t dropped;

/* Emulation script: each step waits delay_ms, then sets the virtual mask. */
typedef struct {
  uint16_t delay_ms;
  uint8_t mask;
} script_step_t;
static script_step_t script[SCRIPT_SIZE];
static uint32_t s_head, s_tail;
static uint32_t s_step_start;
static uint8_t virt_mask;

static void push(button_evt_type_t type, uint8_t button, uint8_t mask)
{
  uint32_t next = (q_head + 1u) & (QUEUE_SIZE - 1u);
  if (next == q_tail) {
    dropped++;
    return;
  }
  queue[q_head].type = type;
  queue[q_head].button = button;
  queue[q_head].mask = mask;
  queue[q_head].virtual_src = from_virtual[button - 1u];
  q_head = next;
}

static void push1(button_evt_type_t type, uint8_t i)
{
  push(type, (uint8_t)(i + 1u), (uint8_t)(1u << i));
}

bool buttons_raw_pressed(uint8_t button)
{
  if (button < 1u || button > BUTTON_COUNT) {
    return false;
  }
  const gpio_pin_t *p = &btn_in[button - 1u];
  return HAL_GPIO_ReadPin(p->port, p->pin) == HAL_GPIO_PIN_RESET;
}

void buttons_init(void)
{
  uint32_t now = HAL_GetTick();
  for (uint8_t i = 0; i < BUTTON_COUNT; i++) {
    bool raw = buttons_raw_pressed(i + 1u);
    stable[i] = raw;
    last_raw[i] = raw;
    last_change_ms[i] = now;
    /* A button held at boot is ignored until released. */
    level[i] = raw;
    gst[i] = raw ? G_CONSUMED : G_IDLE;
    from_virtual[i] = false;
  }
  q_head = q_tail = 0;
  s_head = s_tail = 0;
  virt_mask = 0;
}

/* ------------------------------------------------------------------ */
/* Recogniser                                                          */

static bool any_consumed(void)
{
  for (uint8_t i = 0; i < BUTTON_COUNT; i++) {
    if (gst[i] == G_CONSUMED) {
      return true;
    }
  }
  return false;
}

static void on_down(uint8_t i, uint32_t now)
{
  push1(BTN_EVT_DOWN, i);

  /* A new press settles pending clicks of the other buttons first. */
  for (uint8_t j = 0; j < BUTTON_COUNT; j++) {
    if (j != i && gst[j] == G_WAIT_DOUBLE) {
      push1(BTN_EVT_SHORT, j);
      gst[j] = G_IDLE;
    }
  }

  if (any_consumed()) {
    gst[i] = G_CONSUMED;   /* extra button during a chord */
    return;
  }

  for (uint8_t j = 0; j < BUTTON_COUNT; j++) {
    if (j != i && gst[j] == G_PRESSED) {
      if (second_click[j]) {
        push1(BTN_EVT_SHORT, j);   /* its first click was a real click */
      }
      uint8_t lo = (j < i) ? j : i;
      push(BTN_EVT_CHORD, (uint8_t)(lo + 1u), (uint8_t)((1u << i) | (1u << j)));
      gst[i] = G_CONSUMED;
      gst[j] = G_CONSUMED;
      return;
    }
  }

  second_click[i] = (gst[i] == G_WAIT_DOUBLE);
  gst[i] = G_PRESSED;
  t_down[i] = now;
}

static void on_up(uint8_t i, uint32_t now)
{
  push1(BTN_EVT_UP, i);

  switch (gst[i]) {
    case G_PRESSED:
      if (second_click[i]) {
        push1(BTN_EVT_DOUBLE, i);
        gst[i] = G_IDLE;
      } else if (double_mask & (1u << i)) {
        gst[i] = G_WAIT_DOUBLE;
        t_up[i] = now;
      } else {
        push1(BTN_EVT_SHORT, i);
        gst[i] = G_IDLE;
      }
      break;
    default:   /* HELD, CONSUMED */
      gst[i] = G_IDLE;
      break;
  }
}

static void on_tick(uint8_t i, uint32_t now)
{
  switch (gst[i]) {
    case G_PRESSED:
      if ((now - t_down[i]) >= timing.long_ms) {
        if (second_click[i]) {
          push1(BTN_EVT_SHORT, i);   /* click followed by a long press */
        }
        push1(BTN_EVT_LONG, i);
        gst[i] = G_HELD;
        t_repeat[i] = now;
      }
      break;
    case G_HELD:
      if (timing.repeat_ms != 0u && (now - t_repeat[i]) >= timing.repeat_ms) {
        push1(BTN_EVT_REPEAT, i);
        t_repeat[i] += timing.repeat_ms;
      }
      break;
    case G_WAIT_DOUBLE:
      if ((now - t_up[i]) > timing.double_ms) {
        push1(BTN_EVT_SHORT, i);
        gst[i] = G_IDLE;
      }
      break;
    default:
      break;
  }
}

/* ------------------------------------------------------------------ */

static void run_script(uint32_t now)
{
  while (s_tail != s_head && (now - s_step_start) >= script[s_tail].delay_ms) {
    s_step_start += script[s_tail].delay_ms;
    virt_mask = script[s_tail].mask;
    s_tail = (s_tail + 1u) & (SCRIPT_SIZE - 1u);
  }
}

void buttons_poll(void)
{
  uint32_t now = HAL_GetTick();

  for (uint8_t i = 0; i < BUTTON_COUNT; i++) {
    bool raw = buttons_raw_pressed(i + 1u);
    if (raw != last_raw[i]) {
      last_raw[i] = raw;
      last_change_ms[i] = now;
    } else if (raw != stable[i] && (now - last_change_ms[i]) >= DEBOUNCE_MS) {
      stable[i] = raw;
    }
  }

  run_script(now);
#if INKVAULT_DEV_COMMANDS
  static uint8_t told;                         /* the kernel counts emulated presses too (kconfirm.h) */
  if (virt_mask != told) {
    told = virt_mask;
    kconfirm_virtual(virt_mask);
  }
#endif

  for (uint8_t i = 0; i < BUTTON_COUNT; i++) {
    bool virt = (virt_mask & (1u << i)) != 0u;
    bool lv = stable[i] || virt;
    if (lv != level[i]) {
      level[i] = lv;
      if (lv) {
        from_virtual[i] = virt && !stable[i];
        on_down(i, now);
      } else {
        on_up(i, now);
      }
    }
    on_tick(i, now);
  }
}

bool buttons_get_event(button_evt_t *evt)
{
  if (q_tail == q_head) {
    return false;
  }
  *evt = queue[q_tail];
  q_tail = (q_tail + 1u) & (QUEUE_SIZE - 1u);
  return true;
}

bool buttons_is_pressed(uint8_t button)
{
  if (button < 1u || button > BUTTON_COUNT) {
    return false;
  }
  return level[button - 1u];
}

void buttons_get_timing(buttons_timing_t *t)
{
  *t = timing;
}

void buttons_set_timing(const buttons_timing_t *t)
{
  timing = *t;
}

void buttons_set_double_mask(uint8_t mask)
{
  double_mask = mask & BUTTON_MASK_ALL;
}

uint8_t buttons_get_double_mask(void)
{
  return double_mask;
}

uint32_t buttons_dropped_events(void)
{
  return dropped;
}

/* ------------------------------------------------------------------ */
/* Console emulation                                                   */

static uint32_t script_free(void)
{
  return (SCRIPT_SIZE - 1u) - ((s_head - s_tail) & (SCRIPT_SIZE - 1u));
}

static bool script_add(const script_step_t *steps, uint32_t n)
{
  if (n + 1u > script_free()) {
    return false;
  }
  if (s_head == s_tail) {
    s_step_start = HAL_GetTick();
  }
  for (uint32_t k = 0; k < n; k++) {
    script[s_head] = steps[k];
    s_head = (s_head + 1u) & (SCRIPT_SIZE - 1u);
  }
  /* Quiet gap so that consecutive commands are never merged into a double. */
  script[s_head].delay_ms = (uint16_t)(timing.double_ms + 50u);
  script[s_head].mask = 0;
  s_head = (s_head + 1u) & (SCRIPT_SIZE - 1u);
  return true;
}

static bool valid(uint8_t b)
{
  return b >= 1u && b <= BUTTON_COUNT;
}

bool buttons_emulate_click(uint8_t b)
{
  if (!valid(b)) return false;
  const script_step_t s[] = { { 0, BUTTON_MASK(b) }, { EMU_CLICK_MS, 0 } };
  return script_add(s, 2);
}

bool buttons_emulate_long(uint8_t b, uint16_t hold_ms)
{
  if (!valid(b)) return false;
  if (hold_ms == 0u) {
    hold_ms = (uint16_t)(timing.long_ms + 200u);
  }
  const script_step_t s[] = { { 0, BUTTON_MASK(b) }, { hold_ms, 0 } };
  return script_add(s, 2);
}

bool buttons_emulate_double(uint8_t b)
{
  if (!valid(b)) return false;
  const script_step_t s[] = {
    { 0, BUTTON_MASK(b) }, { EMU_CLICK_MS, 0 }, { EMU_GAP_MS, BUTTON_MASK(b) }, { EMU_CLICK_MS, 0 },
  };
  return script_add(s, 4);
}

bool buttons_emulate_chord(uint8_t a, uint8_t b, uint16_t hold_ms)
{
  if (!valid(a) || !valid(b) || a == b) return false;
  if (hold_ms == 0u) {
    hold_ms = 150u;
  }
  const script_step_t s[] = {
    { 0, BUTTON_MASK(a) },
    { EMU_CHORD_LAG_MS, (uint8_t)(BUTTON_MASK(a) | BUTTON_MASK(b)) },
    { hold_ms, 0 },
  };
  return script_add(s, 3);
}

bool buttons_emulate_over(uint8_t a, uint8_t b, uint16_t b_ms)
{
  if (!valid(a) || !valid(b) || a == b) return false;
  if (b_ms == 0u) b_ms = EMU_CLICK_MS;
  const script_step_t s[] = {
    { 0, BUTTON_MASK(a) },
    { 1500u, (uint8_t)(BUTTON_MASK(a) | BUTTON_MASK(b)) },
    { b_ms, BUTTON_MASK(a) },
    { 2000u, 0 },
  };
  return script_add(s, 4);
}

const char *buttons_evt_name(button_evt_type_t type)
{
  switch (type) {
    case BTN_EVT_DOWN:   return "down";
    case BTN_EVT_UP:     return "up";
    case BTN_EVT_SHORT:  return "short";
    case BTN_EVT_DOUBLE: return "double";
    case BTN_EVT_LONG:   return "long";
    case BTN_EVT_REPEAT: return "repeat";
    case BTN_EVT_CHORD:  return "chord";
    default:             return "none";
  }
}
