/* Bank-2 flash driver, see nvm.h. Register level through the LL driver:
 * never touches option bytes (no OPTCR/OPTKEYR access). */
#include "nvm.h"
#include "fault.h"

#include <string.h>

#include "main.h"
#include "mx_icache.h"
#include "stm32c5xx_ll_flash.h"

#define TIMEOUT_MS        100u
#define FLASH_ERR_FLAGS   LL_FLASH_FLAG_ERRORS_ALL

static nvm_stats_t stats;
static volatile bool ecc_error;

/* ------------------------------------------------------------------ */
/* ECC double error -> NMI                                             */

void NMI_Handler(void)
{
  uint32_t det = FLASH->ECCDETR;
  if (det & FLASH_ECCDETR_ECCD_Msk) {
    stats.ecc_errors++;
    stats.last_ecc_addr = det;
    FLASH->ECCDETR = det | FLASH_ECCDETR_ECCD_Msk;   /* write 1 to clear */
    ecc_error = true;
    return;
  }
  fault_trap();                                      /* unexpected NMI: record, wipe RAM, reset */
}

/* ------------------------------------------------------------------ */

static bool range_ok(uint32_t offset, size_t len)
{
  return offset < NVM_SIZE && len <= NVM_SIZE - offset;
}

static nvm_status_t wait_idle(void)
{
  uint32_t t0 = HAL_GetTick();
  while (LL_FLASH_IsActiveFlag_BSY(FLASH) || LL_FLASH_IsActiveFlag_WBNE(FLASH) ||
         LL_FLASH_IsActiveFlag_DBNE(FLASH)) {
    if ((HAL_GetTick() - t0) > TIMEOUT_MS) {
      return NVM_ERR_TIMEOUT;
    }
  }
  return NVM_OK;
}

static nvm_status_t check_errors(void)
{
  uint32_t err = FLASH->SR & FLASH_ERR_FLAGS;
  if (err) {
    stats.last_flash_error = err;
    LL_FLASH_ClearFlag(FLASH, FLASH_ERR_FLAGS);
    return NVM_ERR_FLASH;
  }
  return NVM_OK;
}

static void unlock(void)
{
  /* Unlocking an unlocked register locks it until reset: check first. */
  if (LL_FLASH_IsLocked(FLASH)) {
    LL_FLASH_SetUnlockKey(FLASH, LL_FLASH_KEY1);
    LL_FLASH_SetUnlockKey(FLASH, LL_FLASH_KEY2);
  }
}

static void after_change(void)
{
  LL_FLASH_Lock(FLASH);
  (void)HAL_ICACHE_Invalidate(mx_icache_gethandle());   /* drop stale cached lines */
}

nvm_status_t nvm_erase_page(uint32_t page)
{
  if (page >= NVM_PAGES) {
    return NVM_ERR_RANGE;
  }
  nvm_status_t r = wait_idle();
  if (r != NVM_OK) return r;
  LL_FLASH_ClearFlag(FLASH, FLASH_ERR_FLAGS | LL_FLASH_FLAG_EOP);
  unlock();
  LL_FLASH_StartErasePage(FLASH, LL_FLASH_ERASE_BANK_2, LL_FLASH_ERASE_USER_AREA, page);
  r = wait_idle();
  LL_FLASH_DisablePageErase(FLASH);
  if (r == NVM_OK) r = check_errors();
  after_change();
  if (r == NVM_OK) {
    stats.erases++;
    if (!nvm_is_erased(page * NVM_PAGE_SIZE, NVM_PAGE_SIZE)) r = NVM_ERR_VERIFY;
  }
  return r;
}

nvm_status_t nvm_program(uint32_t offset, const void *data, size_t len)
{
  const uint8_t *src = data;
  if ((offset % NVM_UNIT) != 0u || (len % NVM_UNIT) != 0u || !range_ok(offset, len)) {
    return NVM_ERR_RANGE;
  }
  if (!nvm_is_erased(offset, len)) {
    return NVM_ERR_NOT_ERASED;
  }
  nvm_status_t r = wait_idle();
  if (r != NVM_OK) return r;
  LL_FLASH_ClearFlag(FLASH, FLASH_ERR_FLAGS | LL_FLASH_FLAG_EOP);
  unlock();
  LL_FLASH_EnableProgramming(FLASH);
  for (size_t i = 0; i < len && r == NVM_OK; i += NVM_UNIT) {
    volatile uint32_t *dst = (volatile uint32_t *)(NVM_BASE + offset + i);
    uint32_t w[4];
    memcpy(w, src + i, sizeof(w));
    for (int k = 0; k < 4; k++) {
      dst[k] = w[k];                     /* the 4th word starts the 128-bit write */
    }
    __DSB();
    r = wait_idle();
    if (r == NVM_OK) r = check_errors();
    if (r == NVM_OK) stats.units_written++;
  }
  LL_FLASH_DisableProgramming(FLASH);
  after_change();
  if (r == NVM_OK && memcmp((const void *)(NVM_BASE + offset), data, len) != 0) {
    r = NVM_ERR_VERIFY;
  }
  return r;
}

nvm_status_t nvm_read(uint32_t offset, void *buf, size_t len)
{
  if (!range_ok(offset, len)) {
    return NVM_ERR_RANGE;
  }
  ecc_error = false;
  memcpy(buf, (const void *)(NVM_BASE + offset), len);
  __DSB();
  if (FLASH->ECCCORR & FLASH_ECCCORR_ECCC_Msk) {
    stats.ecc_corrected++;
    FLASH->ECCCORR = FLASH->ECCCORR | FLASH_ECCCORR_ECCC_Msk;
  }
  return ecc_error ? NVM_ERR_ECC : NVM_OK;
}

bool nvm_is_erased(uint32_t offset, size_t len)
{
  if (!range_ok(offset, len)) {
    return false;
  }
  const uint32_t *p = (const uint32_t *)(NVM_BASE + (offset & ~3u));
  for (size_t i = 0; i < (len + 3u) / 4u; i++) {
    if (p[i] != 0xFFFFFFFFu) return false;
  }
  return true;
}

const char *nvm_status_name(nvm_status_t s)
{
  static const char *const names[] = { "ok", "range", "not erased", "flash error", "timeout", "ECC error",
                                       "verify failed" };
  return (s <= NVM_ERR_VERIFY) ? names[s] : "?";
}

void nvm_get_stats(nvm_stats_t *st)
{
  *st = stats;
}
