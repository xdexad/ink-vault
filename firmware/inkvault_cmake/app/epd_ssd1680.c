/* SSD1680 e-paper driver, see epd_ssd1680.h.
 * Command sequence follows the SSD1680 datasheet and WeAct's 2.9" reference
 * drivers (datasheets/display/weact_epaper_module/). */
#include "epd_ssd1680.h"

#include <string.h>

#include "main.h"
#include "mx_spi1.h"
#include "kband.h"

#define PIN_CS_PORT    HAL_GPIOB
#define PIN_CS         HAL_GPIO_PIN_5
#define PIN_DC_PORT    HAL_GPIOC
#define PIN_DC         HAL_GPIO_PIN_6
#define PIN_RES_PORT   HAL_GPIOA
#define PIN_RES        HAL_GPIO_PIN_9
#define PIN_BUSY_PORT  HAL_GPIOA
#define PIN_BUSY       HAL_GPIO_PIN_8

#define BUSY_TIMEOUT_MS  45000u   /* FULL refresh takes ~21 s at room temperature */

/* SSD1680 commands */
#define CMD_DRIVER_OUTPUT      0x01
#define CMD_DEEP_SLEEP         0x10
#define CMD_DATA_ENTRY_MODE    0x11
#define CMD_SW_RESET           0x12
#define CMD_TEMP_SENSOR        0x18
#define CMD_MASTER_ACTIVATE    0x20
#define CMD_DISPLAY_UPDATE_1   0x21
#define CMD_DISPLAY_UPDATE_2   0x22
#define CMD_WRITE_RAM_BW       0x24
#define CMD_WRITE_RAM_RED      0x26
#define CMD_WRITE_LUT          0x32
#define CMD_BORDER_WAVEFORM    0x3C
#define CMD_RAM_X_RANGE        0x44
#define CMD_RAM_Y_RANGE        0x45
#define CMD_RAM_X_COUNTER      0x4E
#define CMD_RAM_Y_COUNTER      0x4F

/* Display Update Control 2 sequences */
#define UPD_POWER_ON           0xF8  /* clock+analog on, load temp + OTP LUT */
#define UPD_FULL               0xF7  /* full sequence, OTP LUT, display mode 1 */
#define UPD_PARTIAL            0xCC  /* clock+analog on, display mode 2, register LUT */

/* Partial-update waveforms for register 0x32 (153 bytes: LUT0..4 (5 x 12),
 * TP/RP groups (12 x 7), FR (6), XON (3)).
 *
 * In display mode 2 the controller picks the LUT from (RED RAM bit, BW RAM
 * bit) = (old pixel, new pixel), SSD1680 table 6-4/6-5:
 *   LUT0 old black -> new black     LUT1 old black -> new white
 *   LUT2 old white -> new black     LUT3 old white -> new white
 * Voltages per phase: 00 VSS, 01 VSH1 (to black), 10 VSL (to white).
 *
 * WeAct's black/white driver (lut_partial) gives unchanged pixels a short
 * "keep" pulse (LUT0: VSH1, LUT3: VSL). On this black/white/RED panel that
 * pulse erases red: red pixels are white in the BW plane, so every partial
 * refresh hits them with VSL and the red fades to white, while the VSH1
 * pulses on black pixels slowly pull red particles up (reddish tint).
 * Default is therefore EPD_LUT_KEEP: only changed pixels are driven. */
static const uint8_t lut_partial_weact[153] = {
  0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,   /* LUT0 B->B */
  0x80, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,   /* LUT1 B->W */
  0x40, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,   /* LUT2 W->B */
  0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,   /* LUT3 W->W */
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,   /* LUT4 */
  0x0A, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
  0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x22, 0x22, 0x22, 0x22, 0x22, 0x22,
  0x00, 0x00, 0x00,
};

/* Same timing, unchanged pixels (LUT0, LUT3) are not driven at all. */
static const uint8_t lut_partial_keep[153] = {
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,   /* LUT0 B->B: none */
  0x80, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,   /* LUT1 B->W */
  0x40, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,   /* LUT2 W->B */
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,   /* LUT3 W->W: none */
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,   /* LUT4 */
  0x0A, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
  0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x22, 0x22, 0x22, 0x22, 0x22, 0x22,
  0x00, 0x00, 0x00,
};

static const uint8_t *const partial_luts[EPD_LUT_COUNT] = {
  [EPD_LUT_KEEP] = lut_partial_keep,
  [EPD_LUT_WEACT] = lut_partial_weact,
};
static epd_lut_t partial_lut = EPD_LUT_KEEP;

/* Black/white image currently on the panel: the "old" data for PARTIAL. */
static uint8_t shown_bw[EPD_FB_SIZE];

/* Non-blocking state machine: (re)init sequence and refresh waits. */
typedef enum {
  ST_IDLE = 0,
  ST_RESET_LOW,       /* RES held low */
  ST_RESET_HIGH,      /* RES released, settle */
  ST_WAIT_RESET,      /* BUSY after hardware reset */
  ST_SWRESET_DELAY,   /* after SW reset command */
  ST_WAIT_SWRESET,    /* BUSY after SW reset */
  ST_WAIT_POWER_ON,   /* BUSY while clock/analog power up and OTP load */
  ST_SEND_PLANE,      /* a RAM plane is streaming over SPI1 (LPDMA) */
  ST_WAIT_REFRESH,    /* BUSY while the waveform runs */
} epd_state_t;

typedef enum { JOB_NONE = 0, JOB_INIT, JOB_FULL, JOB_PARTIAL } epd_job_t;

#define RESET_PULSE_MS     20u
#define RESET_SETTLE_MS    20u
#define SWRESET_DELAY_MS   10u
#define INIT_TIMEOUT_MS    1000u
#define POWER_ON_TIMEOUT_MS 2000u

static epd_state_t state;
static uint32_t state_t0;
static epd_job_t job;
static const uint8_t *job_bw;
static const uint8_t *job_red;
static bool need_reinit = true;      /* controller not initialised / asleep / failed */
static bool partial_lut_loaded;
static epd_status_t pending_error = EPD_OK;
static uint32_t refresh_start_ms;
static uint32_t last_refresh_ms;

/* Frame planes: command + 4736 bytes each, sent by LPDMA when available. */
#define PLANE_TIMEOUT_MS   100u    /* 4736 B at 4.5 MHz take ~8.5 ms */
typedef struct {
  uint8_t cmd;
  const uint8_t *data;   /* NULL = fill with 0x00 */
} plane_t;
static plane_t planes[2];
static uint8_t plane_idx;
static uint8_t post_update;          /* Display Update Control 2 value */
static volatile bool dma_busy;
static volatile bool dma_error;
static bool dma_usable;
static bool dma_checked;

static inline void cs(bool level)
{
  HAL_GPIO_WritePin(PIN_CS_PORT, PIN_CS, level ? HAL_GPIO_PIN_SET : HAL_GPIO_PIN_RESET);
}

static inline void dc(bool data)
{
  HAL_GPIO_WritePin(PIN_DC_PORT, PIN_DC, data ? HAL_GPIO_PIN_SET : HAL_GPIO_PIN_RESET);
}

bool epd_busy_pin(void)
{
  return HAL_GPIO_ReadPin(PIN_BUSY_PORT, PIN_BUSY) == HAL_GPIO_PIN_SET;
}

/* Blocking transfers go through the kernel (kband.h), which adds its confirmation band to the panel. */
static epd_status_t spi_tx(const uint8_t *data, uint32_t len)
{
  while (len > 0u) {
    uint32_t n = len > 1024u ? 1024u : len;
    if (kband_tx(data, n) != 0) {
      return EPD_ERR_SPI;
    }
    data += n;
    len -= n;
  }
  return EPD_OK;
}

static epd_status_t cmd(uint8_t c, const uint8_t *data, uint32_t len)
{
  epd_status_t st;
  cs(false);
  dc(false);
  st = spi_tx(&c, 1);
  if (st == EPD_OK && len > 0u) {
    dc(true);
    st = spi_tx(data, len);
  }
  cs(true);
  dc(true);
  return st;
}

static epd_status_t cmd1(uint8_t c, uint8_t d0)
{
  return cmd(c, &d0, 1);
}

static epd_status_t cmd2(uint8_t c, uint8_t d0, uint8_t d1)
{
  const uint8_t d[2] = { d0, d1 };
  return cmd(c, d, 2);
}

static epd_status_t set_ram_pointer(void)
{
  /* Data entry mode 0x01: X increments, Y decrements, start at Y = 295. */
  epd_status_t st = cmd1(CMD_RAM_X_COUNTER, 0x00);
  if (st == EPD_OK) {
    st = cmd2(CMD_RAM_Y_COUNTER, (EPD_NATIVE_H - 1u) & 0xFFu, ((EPD_NATIVE_H - 1u) >> 8) & 0x01u);
  }
  return st;
}

#define TRY(x) do { epd_status_t _s = (x); if (_s != EPD_OK) return _s; } while (0)

static void set_state(epd_state_t st)
{
  state = st;
  state_t0 = HAL_GetTick();
}

static void fail(epd_status_t err)
{
  pending_error = err;
  need_reinit = true;
  job = JOB_NONE;
  state = ST_IDLE;
}

/* Register setup after SW reset, then power on and load the OTP waveform. */
static epd_status_t send_config(void)
{
  /* MUX = 296 gate lines, scan direction as in WeAct reference (TB = 1). */
  const uint8_t drv[3] = { (EPD_NATIVE_H - 1u) & 0xFFu, ((EPD_NATIVE_H - 1u) >> 8) & 0x01u, 0x01 };
  const uint8_t yr[4] = { (EPD_NATIVE_H - 1u) & 0xFFu, ((EPD_NATIVE_H - 1u) >> 8) & 0x01u, 0x00, 0x00 };

  TRY(cmd(CMD_DRIVER_OUTPUT, drv, 3));
  TRY(cmd1(CMD_DATA_ENTRY_MODE, 0x01));
  TRY(cmd2(CMD_RAM_X_RANGE, 0x00, EPD_ROW_BYTES - 1u));
  TRY(cmd(CMD_RAM_Y_RANGE, yr, 4));
  TRY(cmd1(CMD_BORDER_WAVEFORM, 0x05));
  /* Red and BW RAM normal; source output S8..S167 (128-pixel panel). */
  TRY(cmd2(CMD_DISPLAY_UPDATE_1, 0x00, 0x80));
  TRY(cmd1(CMD_TEMP_SENSOR, 0x80));   /* internal temperature sensor */
  TRY(set_ram_pointer());
  TRY(cmd1(CMD_DISPLAY_UPDATE_2, UPD_POWER_ON));
  return cmd(CMD_MASTER_ACTIVATE, NULL, 0);
}

/* LPDMA1 CH0 is linked to SPI1 TX by the generated mx_spi1_init(). If
 * the channel has a hardware trigger configured (TRIGPOL != 0) it would wait
 * for that trigger forever, so the driver falls back to blocking SPI. */
static bool dma_check(void)
{
  if (!dma_checked) {
    dma_checked = true;
    dma_usable = (LPDMA1_CH0->CTR2 & DMA_CTR2_TRIGPOL_Msk) == 0u;
  }
  return dma_usable;
}

bool epd_dma_enabled(void)
{
  return dma_check();
}

void HAL_SPI_TxCpltCallback(hal_spi_handle_t *hspi)
{
  (void)hspi;
  dma_busy = false;
}

void HAL_SPI_ErrorCallback(hal_spi_handle_t *hspi)
{
  (void)hspi;
  dma_error = true;
  dma_busy = false;
}

/* Command byte (blocking), then the plane: DMA if possible. CS stays low
 * until plane_done(). */
static epd_status_t plane_start(const plane_t *pl)
{
  TRY(set_ram_pointer());
  cs(false);
  dc(false);
  epd_status_t st = spi_tx(&pl->cmd, 1);
  dc(true);
  if (st != EPD_OK) {
    cs(true);
    return st;
  }
  if (pl->data == NULL) {
    uint8_t zero[64];
    memset(zero, 0, sizeof(zero));
    for (uint32_t i = 0; st == EPD_OK && i < EPD_FB_SIZE; i += sizeof(zero)) {
      st = spi_tx(zero, sizeof(zero));
    }
    dma_busy = false;
    return st;
  }
  if (dma_check()) {
    dma_error = false;
    dma_busy = true;
    if (HAL_SPI_Transmit_DMA(mx_spi1_gethandle(), pl->data, EPD_FB_SIZE) != HAL_OK) {
      dma_busy = false;
      cs(true);
      return EPD_ERR_SPI;
    }
    return EPD_OK;
  }
  dma_busy = false;
  return spi_tx(pl->data, EPD_FB_SIZE);
}

/* Prepare the frame of the current job and start streaming the first plane. */
static void start_frame(void)
{
  epd_status_t r;
  if (job == JOB_FULL) {
    r = cmd1(CMD_BORDER_WAVEFORM, 0x05);
    planes[0] = (plane_t){ CMD_WRITE_RAM_BW, job_bw };
    planes[1] = (plane_t){ CMD_WRITE_RAM_RED, job_red };
    post_update = UPD_FULL;
  } else {
    r = EPD_OK;
    if (!partial_lut_loaded) {
      r = cmd(CMD_WRITE_LUT, partial_luts[partial_lut], 153u);
      if (r == EPD_OK) r = cmd1(CMD_BORDER_WAVEFORM, 0x80);   /* border follows the LUT */
      partial_lut_loaded = (r == EPD_OK);
    }
    /* In display mode 2 the red RAM holds the previous b/w image. */
    planes[0] = (plane_t){ CMD_WRITE_RAM_RED, shown_bw };
    planes[1] = (plane_t){ CMD_WRITE_RAM_BW, job_bw };
    post_update = UPD_PARTIAL;
  }
  if (r == EPD_OK) {
    plane_idx = 0;
    r = plane_start(&planes[0]);
  }
  if (r != EPD_OK) {
    fail(r);
    return;
  }
  set_state(ST_SEND_PLANE);
}

/* Called while in ST_SEND_PLANE. */
static void plane_poll(uint32_t elapsed)
{
  if (dma_busy) {
    if (elapsed > PLANE_TIMEOUT_MS) {
      (void)HAL_SPI_Abort(mx_spi1_gethandle());
      dma_busy = false;
      cs(true);
      fail(EPD_ERR_SPI);
    }
    return;
  }
  cs(true);
  if (dma_error) {
    fail(EPD_ERR_SPI);
    return;
  }
  if (++plane_idx < 2u) {
    epd_status_t r = plane_start(&planes[plane_idx]);
    if (r != EPD_OK) {
      fail(r);
    } else {
      set_state(ST_SEND_PLANE);
    }
    return;
  }
  epd_status_t r = cmd1(CMD_DISPLAY_UPDATE_2, post_update);
  if (r == EPD_OK) r = cmd(CMD_MASTER_ACTIVATE, NULL, 0);
  if (r != EPD_OK) {
    fail(r);
    return;
  }
  memcpy(shown_bw, job_bw, EPD_FB_SIZE);   /* after the DMA used shown_bw */
  refresh_start_ms = HAL_GetTick();
  set_state(ST_WAIT_REFRESH);
}

/* Start the hardware reset + init sequence; the job continues afterwards. */
static void start_reinit(void)
{
  partial_lut_loaded = false;
  cs(true);
  dc(true);
  HAL_GPIO_WritePin(PIN_RES_PORT, PIN_RES, HAL_GPIO_PIN_RESET);
  set_state(ST_RESET_LOW);
}

/* Advance the state machine; never blocks longer than one SPI burst. */
static void epd_poll(void)
{
  uint32_t elapsed = HAL_GetTick() - state_t0;
  bool busy = epd_busy_pin();

  switch (state) {
    case ST_IDLE:
      break;
    case ST_RESET_LOW:
      if (elapsed >= RESET_PULSE_MS) {
        HAL_GPIO_WritePin(PIN_RES_PORT, PIN_RES, HAL_GPIO_PIN_SET);
        set_state(ST_RESET_HIGH);
      }
      break;
    case ST_RESET_HIGH:
      if (elapsed >= RESET_SETTLE_MS) {
        set_state(ST_WAIT_RESET);
      }
      break;
    case ST_WAIT_RESET:
      if (!busy) {
        epd_status_t r = cmd(CMD_SW_RESET, NULL, 0);
        if (r != EPD_OK) { fail(r); break; }
        set_state(ST_SWRESET_DELAY);
      } else if (elapsed > INIT_TIMEOUT_MS) {
        fail(EPD_ERR_TIMEOUT);
      }
      break;
    case ST_SWRESET_DELAY:
      if (elapsed >= SWRESET_DELAY_MS) {
        set_state(ST_WAIT_SWRESET);
      }
      break;
    case ST_WAIT_SWRESET:
      if (!busy) {
        epd_status_t r = send_config();
        if (r != EPD_OK) { fail(r); break; }
        set_state(ST_WAIT_POWER_ON);
      } else if (elapsed > INIT_TIMEOUT_MS) {
        fail(EPD_ERR_TIMEOUT);
      }
      break;
    case ST_WAIT_POWER_ON:
      if (!busy) {
        need_reinit = false;
        if (job == JOB_INIT) {
          job = JOB_NONE;
          state = ST_IDLE;
        } else {
          start_frame();
        }
      } else if (elapsed > POWER_ON_TIMEOUT_MS) {
        fail(EPD_ERR_TIMEOUT);
      }
      break;
    case ST_SEND_PLANE:
      plane_poll(elapsed);
      break;
    case ST_WAIT_REFRESH:
      if (!busy) {
        last_refresh_ms = HAL_GetTick() - refresh_start_ms;
        job = JOB_NONE;
        state = ST_IDLE;
      } else if (elapsed > BUSY_TIMEOUT_MS) {
        fail(EPD_ERR_TIMEOUT);
      }
      break;
  }
}

void epd_set_partial_lut(epd_lut_t lut)
{
  if (lut < EPD_LUT_COUNT) {
    partial_lut = lut;
    partial_lut_loaded = false;   /* reloaded before the next PARTIAL */
  }
}

epd_lut_t epd_get_partial_lut(void)
{
  return partial_lut;
}

void epd_request_reinit(void)
{
  need_reinit = true;
}

epd_status_t epd_init(void)
{
  /* Abort whatever runs: this is the recovery path too. */
  pending_error = EPD_OK;
  job = JOB_INIT;
  start_reinit();
  while (state != ST_IDLE) {
    epd_poll();
  }
  return epd_take_error();
}

epd_status_t epd_refresh_start(const uint8_t *bw, const uint8_t *red, epd_refresh_t mode)
{
  if (epd_is_busy()) {
    return EPD_ERR_BUSY;
  }
  job = (mode == EPD_REFRESH_FULL) ? JOB_FULL : JOB_PARTIAL;
  job_bw = bw;
  job_red = red;
  /* FULL after PARTIAL needs the OTP waveform back: re-init the controller. */
  if (need_reinit || (mode == EPD_REFRESH_FULL && partial_lut_loaded)) {
    start_reinit();
    return EPD_OK;
  }
  start_frame();
  return (state == ST_IDLE) ? epd_take_error() : EPD_OK;
}

bool epd_is_busy(void)
{
  epd_poll();
  return state != ST_IDLE;
}

epd_status_t epd_take_error(void)
{
  epd_status_t e = pending_error;
  pending_error = EPD_OK;
  return e;
}

uint32_t epd_last_refresh_ms(void)
{
  return last_refresh_ms;
}

void epd_set_shown(const uint8_t *bw)
{
  if (!epd_is_busy()) memcpy(shown_bw, bw, EPD_FB_SIZE);
}

epd_status_t epd_sleep(void)
{
  if (epd_is_busy()) {
    return EPD_ERR_BUSY;
  }
  need_reinit = true;
  return cmd1(CMD_DEEP_SLEEP, 0x01);
}
