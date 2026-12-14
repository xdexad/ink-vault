/* Bootloader self-update, see bootupd.h. Kernel object. Bank-1 flash writes at register level, like the
 * bootloader's own boot_flash.c; never touches option bytes (the write-protection state is only read). */
#include "bootupd.h"

#include <string.h>

#include "main.h"
#include "mx_icache.h"
#include "crypto.h"
#include "ecc_p256.h"
#include "kconfirm.h"
#include "kernel.h"
#include "mpu.h"
#include "pvd.h"
#include "../../bootloader/boot_image.h"
#include "../../bootloader/boot_keys.h"

#define IV_FLAG_BOOT    0x00000002u      /* manifest flag: a bootloader image (fw_sign.py sign-boot) */
#define FLASH_TIMEOUT_MS 200u
#define BANK1_PAGE(a)   (((a) - IV_BOOT_BASE) / IV_PAGE_SIZE)

static struct {
  bool begun;                            /* staging area erased since the last reset */
  uint32_t written;                      /* bytes programmed from offset 0 on */
  bool checked;
  uint32_t arg;
} st;

static const iv_manifest_t *staged(void)
{
  return (const iv_manifest_t *)BOOTUPD_STAGE;
}

static const iv_boot_info_t *boot_info_at(uint32_t base)
{
  return (const iv_boot_info_t *)(base + IV_BOOT_INFO_OFS);
}

/* ------------------------------------------------------------------ */
/* Flash, bank 1                                                       */

static bool wait_idle(void)
{
  uint32_t t0 = HAL_GetTick();
  while (LL_FLASH_IsActiveFlag_BSY(FLASH) || LL_FLASH_IsActiveFlag_WBNE(FLASH) || LL_FLASH_IsActiveFlag_DBNE(FLASH)) {
    if (HAL_GetTick() - t0 > FLASH_TIMEOUT_MS) return false;
  }
  return true;
}

static bool flash_errors(void)
{
  uint32_t e = FLASH->SR & LL_FLASH_FLAG_ERRORS_ALL;
  if (e) LL_FLASH_ClearFlag(FLASH, LL_FLASH_FLAG_ERRORS_ALL);
  return e != 0u;
}

static void flash_unlock(void)
{
  if (LL_FLASH_IsLocked(FLASH)) {        /* a second unlock would lock it until reset */
    LL_FLASH_SetUnlockKey(FLASH, LL_FLASH_KEY1);
    LL_FLASH_SetUnlockKey(FLASH, LL_FLASH_KEY2);
  }
}

static void flash_done(void)
{
  LL_FLASH_Lock(FLASH);
  (void)HAL_ICACHE_Invalidate(mx_icache_gethandle());   /* drop stale cached lines */
}

/* Only the two bootloader pages and the staging pages are ever written here. */
static bool writable(uint32_t addr, uint32_t len)
{
  if (addr >= BOOTUPD_STAGE && addr < IV_APP_END) return len <= IV_APP_END - addr;
  return addr >= IV_BOOT_BASE && addr < IV_BOOT_BASE + BOOTUPD_IMAGE_MAX && len <= IV_BOOT_BASE + BOOTUPD_IMAGE_MAX - addr;
}

static bool erase(uint32_t addr)
{
  if (!writable(addr, IV_PAGE_SIZE) || (addr % IV_PAGE_SIZE) != 0u || !wait_idle()) return false;
  LL_FLASH_ClearFlag(FLASH, LL_FLASH_FLAG_ERRORS_ALL | LL_FLASH_FLAG_EOP);
  flash_unlock();
  LL_FLASH_StartErasePage(FLASH, LL_FLASH_ERASE_BANK_1, LL_FLASH_ERASE_USER_AREA, BANK1_PAGE(addr));
  bool ok = wait_idle();
  LL_FLASH_DisablePageErase(FLASH);
  ok = ok && !flash_errors();
  flash_done();
  const uint32_t *p = (const uint32_t *)addr;
  for (uint32_t i = 0; ok && i < IV_PAGE_SIZE / 4u; i++) {
    if (p[i] != 0xFFFFFFFFu) ok = false;
  }
  return ok;
}

static bool program(uint32_t addr, const uint8_t *src, uint32_t len)
{
  if (!writable(addr, len) || (addr % 16u) != 0u || (len % 16u) != 0u || !wait_idle()) return false;
  LL_FLASH_ClearFlag(FLASH, LL_FLASH_FLAG_ERRORS_ALL | LL_FLASH_FLAG_EOP);
  flash_unlock();
  LL_FLASH_EnableProgramming(FLASH);
  mpu_bank1_writable(true);              /* region 0 is read-only for privileged code too */
  bool ok = true;
  for (uint32_t i = 0; ok && i < len; i += 16u) {
    volatile uint32_t *dst = (volatile uint32_t *)(addr + i);
    uint32_t w[4];
    memcpy(w, src + i, sizeof(w));
    for (int k = 0; k < 4; k++) dst[k] = w[k];   /* the 4th word starts the 128-bit write */
    __DSB();
    ok = wait_idle() && !flash_errors();
  }
  mpu_bank1_writable(false);
  LL_FLASH_DisableProgramming(FLASH);
  flash_done();
  return ok && memcmp((const void *)addr, src, len) == 0;
}

/* ------------------------------------------------------------------ */
/* Steps                                                               */

/* The installed firmware's image must end before the staging area. */
static bool slot_free(void)
{
  const iv_manifest_t *m = (const iv_manifest_t *)IV_MAN_ADDR;
  return m->magic == IV_MAN_MAGIC && m->image_size <= BOOTUPD_STAGE - IV_APP_ADDR;
}

bootupd_status_t bootupd_begin(void)
{
  memset(&st, 0, sizeof(st));
  if (!slot_free()) return BU_ERR_SLOT;
  for (uint32_t a = BOOTUPD_STAGE; a < IV_APP_END; a += IV_PAGE_SIZE) {
    if (!erase(a)) return BU_ERR_FLASH;
  }
  st.begun = true;
  return BU_OK;
}

bootupd_status_t bootupd_write(uint32_t off, const uint8_t *data, uint32_t len)
{
  if (!st.begun) return BU_ERR_STATE;
  if (off != st.written || len == 0u || (len % 16u) != 0u || len > BOOTUPD_STAGE_SIZE ||
      off > BOOTUPD_STAGE_SIZE - len) {
    return BU_ERR_RANGE;                 /* in order, each byte once */
  }
  st.checked = false;
  st.arg = 0u;
  /* copy first: the application could change its buffer while the flash is programmed */
  uint8_t buf[256];
  for (uint32_t done = 0; done < len; ) {
    uint32_t n = len - done > sizeof(buf) ? (uint32_t)sizeof(buf) : len - done;
    memcpy(buf, data + done, n);
    if (!program(BOOTUPD_STAGE + off + done, buf, n)) return BU_ERR_FLASH;
    done += n;
  }
  st.written += len;
  return BU_OK;
}

static bool dev_bootloader_installed(void)
{
  const iv_boot_info_t *cur = boot_info_at(IV_BOOT_BASE);
  return cur->magic == IV_BOOT_INFO_MAGIC && (cur->flags & 1u) != 0u;
}

/* The trusted keys are those of the installed bootloader: a release bootloader trusts the release key only. */
static int key_index(const uint8_t id[8])
{
  const uint8_t *keys[2] = { boot_key_release, boot_key_dev };
  int n = dev_bootloader_installed() ? 2 : 1;
  for (int i = 0; i < n; i++) {
    uint8_t h[CRYPTO_SHA256_LEN];
    if (crypto_sha256(keys[i], ECC_P256_PUB, h) && memcmp(h, id, 8u) == 0) return i;
  }
  return -1;
}

bootupd_status_t bootupd_check(bootupd_info_t *out)
{
  const iv_manifest_t *m = staged();
  const uint8_t *img = (const uint8_t *)(BOOTUPD_STAGE + IV_MAN_SIZE);
  st.checked = false;
  st.arg = 0u;
  if (!st.begun || st.written < IV_MAN_SIZE) return BU_ERR_STATE;
  if (m->magic != IV_MAN_MAGIC || m->format != IV_MAN_FORMAT || m->size != IV_MAN_SIZE ||
      m->load_addr != IV_BOOT_BASE || m->page_size != IV_PAGE_SIZE || (m->flags & IV_FLAG_BOOT) == 0u ||
      m->image_size < 1024u || m->image_size > BOOTUPD_IMAGE_MAX || (m->image_size % 16u) != 0u) {
    return BU_ERR_FORMAT;
  }
  if (st.written < IV_MAN_SIZE + m->image_size) return BU_ERR_STATE;
  int k = key_index(m->key_id);
  if (k < 0) return BU_ERR_KEY;
  const uint8_t *keys[2] = { boot_key_release, boot_key_dev };
  uint8_t h[CRYPTO_SHA256_LEN];
  if (!crypto_sha256(m, IV_MAN_SIGNED, h) || !ecc_p256_verify(keys[k], h, m->sig_r, m->sig_s)) return BU_ERR_SIGNATURE;
  if (!crypto_sha256(img, m->image_size, h) || !crypto_equal(h, m->image_sha256, sizeof(h))) return BU_ERR_HASH;
  for (uint32_t p = 0; p * IV_PAGE_SIZE < m->image_size; p++) {
    uint32_t n = m->image_size - p * IV_PAGE_SIZE;
    if (n > IV_PAGE_SIZE) n = IV_PAGE_SIZE;
    if (!crypto_sha256(img + p * IV_PAGE_SIZE, n, h) || !crypto_equal(h, m->page_sha256[p], sizeof(h))) return BU_ERR_HASH;
  }
  /* the image itself: a stack in SRAM, a reset handler in its own pages, its information block */
  const uint32_t *vec = (const uint32_t *)img;
  const iv_boot_info_t *ni = (const iv_boot_info_t *)(img + IV_BOOT_INFO_OFS);
  if ((vec[0] & 0xFFF00000u) != 0x20000000u || (vec[1] & 1u) == 0u || vec[1] < IV_BOOT_BASE ||
      vec[1] >= IV_BOOT_BASE + m->image_size || m->image_size < IV_BOOT_INFO_OFS + sizeof(*ni) ||
      ni->magic != IV_BOOT_INFO_MAGIC || ni->version != m->version) {
    return BU_ERR_IMAGE;
  }
  bool dev_now = dev_bootloader_installed();
  bool dev_new = (ni->flags & 1u) != 0u;
  if (!dev_now && (dev_new || (m->flags & IV_FLAG_DEV) != 0u)) return BU_ERR_DEV;
  uint32_t cur = boot_info_at(IV_BOOT_BASE)->magic == IV_BOOT_INFO_MAGIC ? boot_info_at(IV_BOOT_BASE)->version : 0u;
  if (!dev_now && m->version <= cur) return BU_ERR_VERSION;
  if (out != NULL) {
    out->version = m->version;
    out->current = cur;
    out->size = m->image_size;
    out->key_index = (uint8_t)k;
    out->dev_boot = dev_new;
    memcpy(out->sha8, m->image_sha256, sizeof(out->sha8));
  }
  st.checked = true;
  st.arg = ((uint32_t)m->image_sha256[0] << 24 | (uint32_t)m->image_sha256[1] << 16 |
            (uint32_t)m->image_sha256[2] << 8 | m->image_sha256[3]) | 1u;     /* never 0 */
  return BU_OK;
}

uint32_t bootupd_arg(void)
{
  return st.checked ? st.arg : 0u;
}

bootupd_status_t bootupd_install(void)
{
  uint32_t arg = st.arg;
  if (!st.checked) return BU_ERR_STATE;
  if (kernel_serving(bootupd_install) && !kconfirm_take(KC_OP_BOOTUPD, arg)) return BU_ERR_DENIED;
  bootupd_info_t info;
  bootupd_status_t r = bootupd_check(&info);           /* again, on what is in flash now */
  if (r != BU_OK) return r;
  if (st.arg != arg) return BU_ERR_STATE;
  if ((FLASH->WRP1R_CUR & 1u) == 0u) return BU_ERR_PROTECTED;   /* group 0 = pages 0..1 (read only, never set) */
  if (pvd_low()) return BU_ERR_POWER;
  const uint8_t *img = (const uint8_t *)(BOOTUPD_STAGE + IV_MAN_SIZE);
  uint32_t padded = info.size;                         /* a multiple of 16 (bootupd_check) */
  /* From here until both pages are written, a power cut leaves no bootloader. */
  for (uint32_t p = 0; p * IV_PAGE_SIZE < BOOTUPD_IMAGE_MAX; p++) {
    uint32_t a = IV_BOOT_BASE + p * IV_PAGE_SIZE;
    if (!erase(a)) return BU_ERR_FLASH;
    if (p * IV_PAGE_SIZE < padded) {
      uint32_t n = padded - p * IV_PAGE_SIZE;
      if (n > IV_PAGE_SIZE) n = IV_PAGE_SIZE;
      if (!program(a, img + p * IV_PAGE_SIZE, n)) return BU_ERR_FLASH;
    }
  }
  uint8_t h[CRYPTO_SHA256_LEN];
  if (!crypto_sha256((const void *)IV_BOOT_BASE, info.size, h) || !crypto_equal(h, staged()->image_sha256, sizeof(h))) {
    return BU_ERR_FLASH;
  }
  for (uint32_t a = BOOTUPD_STAGE; a < IV_APP_END; a += IV_PAGE_SIZE) (void)erase(a);
  memset(&st, 0, sizeof(st));
  return BU_OK;
}

const char *bootupd_status_name(bootupd_status_t s)
{
  static const char *const names[] = { "ok", "nothing staged", "bad offset", "flash error", "firmware too large",
                                       "not a bootloader file", "unknown key", "bad signature", "hash differs",
                                       "not a bootloader image", "not newer", "development bootloader",
                                       "not confirmed", "supply low", "write-protected" };
  return (unsigned)s < sizeof(names) / sizeof(names[0]) ? names[s] : "?";
}
