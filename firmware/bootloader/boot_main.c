/* InkVault bootloader: checks the signature of the installed application at every start and starts it,
 * or stays in update mode (boot_update.c) when the application asked for it, when B1 and B4 are held
 * at power-up, or when no valid signed application is installed. See boot_image.h.
 *
 * Runs on the reset clock (HSIDIV3, 48 MHz), no interrupts; everything it switched on is put back
 * before the application starts, so the application starts as after a reset. Writes no option bytes. */
#include "boot.h"

#include "stm32_hal.h"

__attribute__((section(".boot_info"), used)) const iv_boot_info_t boot_info = {
  .magic = IV_BOOT_INFO_MAGIC,
  .version = BOOT_VERSION,
#if BOOT_RELEASE
  .flags = 0u,
  .key_count = 1u,
  .name = "release",
#else
  .flags = 1u,
  .key_count = 2u,
  .name = "dev",
#endif
};

/* ------------------------------------------------------------------ */
/* Time: the DWT cycle counter, no SysTick interrupt                   */

static uint32_t ms_now, cyc_last, cyc_frac;
static uint32_t demcr_saved, dwt_ctrl_saved;

uint32_t boot_ms(void)
{
  uint32_t c = DWT->CYCCNT;
  cyc_frac += c - cyc_last;
  cyc_last = c;
  uint32_t per = SystemCoreClock / 1000u;
  while (cyc_frac >= per) {
    cyc_frac -= per;
    ms_now++;
  }
  return ms_now;
}

uint32_t HAL_GetTick(void) { return boot_ms(); }

hal_status_t HAL_InitTick(hal_tick_freq_t tick_freq, uint32_t tick_priority)
{
  (void)tick_freq;
  (void)tick_priority;
  return HAL_OK;
}

static void time_start(void)
{
  demcr_saved = CoreDebug->DEMCR;
  CoreDebug->DEMCR |= CoreDebug_DEMCR_TRCENA_Msk;
  dwt_ctrl_saved = DWT->CTRL;
  DWT->CTRL |= DWT_CTRL_CYCCNTENA_Msk;
  cyc_last = DWT->CYCCNT;
}

static void time_stop(void)
{
  DWT->CTRL = dwt_ctrl_saved;
  CoreDebug->DEMCR = demcr_saved;
}

/* ------------------------------------------------------------------ */
/* LEDs (update mode only): LD2 red PG1, LD3 blue PG2, active low      */

void boot_led(int red, int blue)
{
  static bool init;
  if (!init) {
    HAL_RCC_GPIOG_EnableClock();
    GPIOG->BSRR = (1u << 1) | (1u << 2);                /* off */
    GPIOG->MODER = (GPIOG->MODER & ~((3u << 2) | (3u << 4))) | (1u << 2) | (1u << 4);
    init = true;
  }
  if (red >= 0) GPIOG->BSRR = red ? (1u << (1 + 16)) : (1u << 1);
  if (blue >= 0) GPIOG->BSRR = blue ? (1u << (2 + 16)) : (1u << 2);
}

void boot_reset(void)
{
  busb_stop();
  NVIC_SystemReset();
}

/* ------------------------------------------------------------------ */
/* B1 + B4 held at power-up: update mode without the application.
 * B1: drive PH4, input PH5; B4: drive PB4, input PA0 (inputs pulled up, drive pins low). */

typedef struct { GPIO_TypeDef *port; uint32_t moder, pupdr, odr; } pin_save_t;

static void save(pin_save_t *s, GPIO_TypeDef *p)
{
  s->port = p;
  s->moder = p->MODER;
  s->pupdr = p->PUPDR;
  s->odr = p->ODR;
}

static void restore(const pin_save_t *s)
{
  s->port->MODER = s->moder;
  s->port->PUPDR = s->pupdr;
  s->port->ODR = s->odr;
}

static void drive_low(GPIO_TypeDef *p, uint32_t pin)
{
  p->BSRR = 1u << (pin + 16u);
  p->MODER = (p->MODER & ~(3u << (2u * pin))) | (1u << (2u * pin));
}

static void input_pullup(GPIO_TypeDef *p, uint32_t pin)
{
  p->MODER &= ~(3u << (2u * pin));
  p->PUPDR = (p->PUPDR & ~(3u << (2u * pin))) | (1u << (2u * pin));
}

static bool recovery_buttons(void)
{
  bool a_on = HAL_RCC_GPIOA_IsEnabledClock() == HAL_RCC_CLK_ENABLED;
  bool b_on = HAL_RCC_GPIOB_IsEnabledClock() == HAL_RCC_CLK_ENABLED;
  bool h_on = HAL_RCC_GPIOH_IsEnabledClock() == HAL_RCC_CLK_ENABLED;
  HAL_RCC_GPIOA_EnableClock();
  HAL_RCC_GPIOB_EnableClock();
  HAL_RCC_GPIOH_EnableClock();
  pin_save_t sa, sb, sh;
  save(&sa, GPIOA);
  save(&sb, GPIOB);
  save(&sh, GPIOH);
  drive_low(GPIOH, 4u);
  drive_low(GPIOB, 4u);
  input_pullup(GPIOH, 5u);
  input_pullup(GPIOA, 0u);
  bool held = true;
  for (int i = 0; i < 5 && held; i++) {                 /* 5 samples over 20 ms */
    uint32_t t0 = boot_ms();
    while (boot_ms() - t0 < 4u) { }
    held = (GPIOH->IDR & (1u << 5)) == 0u && (GPIOA->IDR & 1u) == 0u;
  }
  restore(&sh);
  restore(&sb);
  restore(&sa);
  if (!a_on) HAL_RCC_GPIOA_DisableClock();
  if (!b_on) HAL_RCC_GPIOB_DisableClock();
  if (!h_on) HAL_RCC_GPIOH_DisableClock();
  return held;
}

/* ------------------------------------------------------------------ */

static void start_app(void)
{
  const uint32_t *vt = (const uint32_t *)IV_APP_ADDR;
  uint32_t sp = vt[0], pc = vt[1];
  if (sp < SRAM1_BASE || sp > SRAM1_BASE + 0x40000u || (pc & 1u) == 0u || pc < IV_APP_ADDR || pc >= IV_APP_END) {
    return;
  }
  time_stop();
  __disable_irq();
  SCB->VTOR = IV_APP_ADDR;
  __DSB();
  __ISB();
  __enable_irq();
  __asm volatile("msr msp, %0\n\tbx %1\n" : : "r"(sp), "r"(pc) : "memory");
}

int main(void)
{
  (void)HAL_Init();                                     /* prefetch, SystemCoreClock; no SysTick (HAL_InitTick) */
  time_start();

  /* the application's request (TAMP backup register; needs the RTC bus clock and backup-domain access) */
  bool rtcapb_on = HAL_RCC_RTCAPB_IsEnabledClock() == HAL_RCC_CLK_ENABLED;
  HAL_RCC_RTCAPB_EnableClock();
  HAL_PWR_DisableRTCDomainWriteProtection();
  bool requested = TAMP->BKP0R == IV_BKP_UPDATE;
  if (requested) TAMP->BKP0R = 0u;
  bool buttons = !requested && recovery_buttons();

  int key = -1;
  if (!requested && !buttons && bv_installed(&key)) {
    floor_raise(((const iv_manifest_t *)IV_MAN_ADDR)->version);   /* first start of an image put there by SWD */
    TAMP->BKP1R = IV_BKP_BOOTED_MAGIC | ((uint32_t)key << 8) | BOOT_VERSION;
    HAL_PWR_EnableRTCDomainWriteProtection();
    if (!rtcapb_on) HAL_RCC_RTCAPB_DisableClock();
    bv_off();
    start_app();                                        /* returns only if the vector table is bad */
  }
  TAMP->BKP1R = 0u;
  HAL_PWR_EnableRTCDomainWriteProtection();
  update_mode(requested || buttons);
  return 0;
}
