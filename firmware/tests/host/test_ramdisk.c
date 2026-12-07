/* Host tests of the vault-gated FAT12 RAM disk (app/ramdisk.c).
 *
 * The real ramdisk.c is linked against fakes of usb_msc_set_present/usb_msc_present,
 * vault_state() (set directly by the test) and crypto_wipe() (which also records the
 * last wiped buffer, so the test can see the disk memory after a lock). */
#include <stdio.h>
#include <string.h>

#include "crypto.h"
#include "ramdisk.h"
#include "vault.h"
#include "version.h"

static int failures, checks;

#define CHECK(cond, msg) do { checks++; if (!(cond)) { printf("FAIL %s:%d %s\n", __FILE__, __LINE__, msg); failures++; } } while (0)

#define DISK_BYTES (RAMDISK_BLOCKS * MSC_BLOCK_SIZE)

/* Defined in ramdisk.c (overrides the weak one in vault.c); not declared in a header. */
void vault_lock_hook(void);

/* ---- fakes --------------------------------------------------------------- */

uint32_t test_uid[3] = { 0x11223344u, 0x55667788u, 0x0A0B0C0Du };

static bool present;
static uint32_t set_present_true, set_present_false;
void usb_msc_set_present(bool p)
{
  present = p;
  if (p) set_present_true++;
  else set_present_false++;
}
bool usb_msc_present(void) { return present; }

static vault_state_t fake_state = VAULT_LOCKED;
vault_state_t vault_state(void) { return fake_state; }

static const uint8_t *last_wipe;
static size_t last_wipe_len;
static uint32_t wipes;
void crypto_wipe(void *p, size_t len)
{
  volatile uint8_t *v = p;
  last_wipe = p;
  last_wipe_len = len;
  wipes++;
  while (len--) *v++ = 0;
}

/* ---- helpers ------------------------------------------------------------- */

static const msc_disk_t *dev;

static uint16_t get16(const uint8_t *p) { return (uint16_t)(p[0] | (p[1] << 8)); }
static uint32_t get32(const uint8_t *p) { return (uint32_t)get16(p) | ((uint32_t)get16(p + 2) << 16); }

static bool block_zero(const uint8_t *b)
{
  for (uint32_t i = 0; i < MSC_BLOCK_SIZE; i++) {
    if (b[i]) return false;
  }
  return true;
}

static bool disk_mem_zero(void)
{
  if (!last_wipe || last_wipe_len != DISK_BYTES) return false;
  for (size_t i = 0; i < last_wipe_len; i++) {
    if (last_wipe[i]) return false;
  }
  return true;
}

/* Checks a freshly formatted disk through the read callback (vault must be unlocked). */
static void check_formatted(const char *what)
{
  uint8_t b[MSC_BLOCK_SIZE];
  char msg[96];

  snprintf(msg, sizeof(msg), "%s: boot sector readable", what);
  CHECK(dev->read(0, b), msg);
  snprintf(msg, sizeof(msg), "%s: boot sector ends 0x55AA", what);
  CHECK(b[510] == 0x55 && b[511] == 0xAA, msg);
  snprintf(msg, sizeof(msg), "%s: FAT12 file system type", what);
  CHECK(memcmp(&b[54], "FAT12   ", 8) == 0, msg);
  snprintf(msg, sizeof(msg), "%s: BPB geometry", what);
  CHECK(b[0] == 0xEB && get16(&b[11]) == MSC_BLOCK_SIZE && b[13] == 1 && get16(&b[14]) == 1 && b[16] == 2 &&
        get16(&b[17]) == 16 && get16(&b[19]) == RAMDISK_BLOCKS && b[21] == 0xF8 && get16(&b[22]) == 1, msg);
  snprintf(msg, sizeof(msg), "%s: volume serial from the unique id", what);
  CHECK(b[38] == 0x29 && get32(&b[39]) == (test_uid[0] ^ test_uid[1] ^ test_uid[2]), msg);
  snprintf(msg, sizeof(msg), "%s: volume label", what);
  CHECK(memcmp(&b[43], "INKVAULT   ", 11) == 0, msg);

  for (uint32_t f = 1; f <= 2; f++) {
    snprintf(msg, sizeof(msg), "%s: FAT %u media byte and README chain", what, (unsigned)f);
    CHECK(dev->read(f, b) && b[0] == 0xF8 && b[1] == 0xFF && b[2] == 0xFF && b[3] == 0xFF && b[4] == 0x0F &&
          b[5] == 0, msg);
  }

  snprintf(msg, sizeof(msg), "%s: root directory readable", what);
  CHECK(dev->read(3, b), msg);
  snprintf(msg, sizeof(msg), "%s: root entry 0 is the volume label", what);
  CHECK(memcmp(&b[0], "INKVAULT   ", 11) == 0 && b[11] == 0x08, msg);
  snprintf(msg, sizeof(msg), "%s: README.TXT in the root directory", what);
  CHECK(memcmp(&b[32], "README  TXT", 11) == 0 && b[32 + 11] == 0x01 && get16(&b[32 + 26]) == 2, msg);
  uint32_t size = get32(&b[32 + 28]);
  snprintf(msg, sizeof(msg), "%s: README size fits one cluster", what);
  CHECK(size > 0 && size <= MSC_BLOCK_SIZE, msg);
  snprintf(msg, sizeof(msg), "%s: rest of the root directory empty", what);
  CHECK(b[64] == 0, msg);

  snprintf(msg, sizeof(msg), "%s: README data in cluster 2", what);
  CHECK(dev->read(4, b) && memcmp(b, "InkVault drive\r\n", 16) == 0, msg);
  if (size <= MSC_BLOCK_SIZE) {
    char text[MSC_BLOCK_SIZE + 1];
    memcpy(text, b, size);
    text[size] = '\0';
    snprintf(msg, sizeof(msg), "%s: README names the firmware version", what);
    CHECK(strstr(text, "(v" FW_VERSION ")") != NULL, msg);
    snprintf(msg, sizeof(msg), "%s: README padded with zeros", what);
    CHECK(size == MSC_BLOCK_SIZE || b[size] == 0, msg);
  }
  snprintf(msg, sizeof(msg), "%s: data area after README empty", what);
  CHECK(dev->read(5, b) && block_zero(b) && dev->read(RAMDISK_BLOCKS - 1u, b) && block_zero(b), msg);
}

/* ---- tests ---------------------------------------------------------------- */

int main(void)
{
  uint8_t b[MSC_BLOCK_SIZE], pattern[MSC_BLOCK_SIZE];
  for (uint32_t i = 0; i < MSC_BLOCK_SIZE; i++) pattern[i] = (uint8_t)(i * 7u + 3u);

  dev = ramdisk_init();
  CHECK(dev != NULL && dev->block_count == RAMDISK_BLOCKS, "init: 128 blocks");
  CHECK(dev->read != NULL && dev->write != NULL, "init: read and write callbacks");
  CHECK(!present && set_present_true == 0, "init: medium not inserted");
  CHECK(last_wipe_len == DISK_BYTES && disk_mem_zero(), "init: disk memory cleared");

  /* Locked: medium absent, callbacks refuse. */
  fake_state = VAULT_LOCKED;
  ramdisk_gate_poll();
  CHECK(!present && set_present_true == 0, "locked: medium absent");
  CHECK(!dev->read(0, b), "locked: read fails");
  CHECK(!dev->write(0, pattern), "locked: write fails");
  CHECK(strcmp(ramdisk_gate_state(), "hidden: vault locked") == 0, "locked: gate state text");
  fake_state = VAULT_NONE;
  ramdisk_gate_poll();
  CHECK(!present && !dev->read(0, b), "no vault: medium absent, read fails");

  /* Unlocked: inserted and freshly formatted. */
  fake_state = VAULT_UNLOCKED;
  ramdisk_gate_poll();
  CHECK(present && set_present_true == 1, "unlocked: medium inserted once");
  CHECK(strcmp(ramdisk_gate_state(), "shown: vault unlocked") == 0, "unlocked: gate state text");
  check_formatted("unlocked");
  CHECK(!dev->read(RAMDISK_BLOCKS, b) && !dev->write(RAMDISK_BLOCKS, pattern), "unlocked: LBA 128 out of range");

  /* Host writes; further polls neither re-insert nor re-format. */
  CHECK(dev->write(10, pattern), "unlocked: write LBA 10");
  ramdisk_gate_poll();
  ramdisk_gate_poll();
  CHECK(set_present_true == 1, "polls while unlocked: no second insert");
  CHECK(dev->read(10, b) && memcmp(b, pattern, sizeof(b)) == 0, "unlocked: written block reads back");

  /* vault_lock(): the hook runs first, while the state is still UNLOCKED. */
  {
    uint32_t w = wipes;
    vault_lock_hook();
    CHECK(!present, "lock hook: medium absent");
    CHECK(wipes == w + 1 && disk_mem_zero(), "lock hook: whole disk buffer zeroed");
    fake_state = VAULT_LOCKED;
    CHECK(!dev->read(10, b) && !dev->read(0, b), "after lock: reads fail");
    CHECK(!dev->write(10, pattern), "after lock: writes fail");
    ramdisk_gate_poll();
    CHECK(!present, "after lock: poll keeps the medium absent");
  }

  /* Unlock again: a fresh drive, the written bytes are gone. */
  fake_state = VAULT_UNLOCKED;
  ramdisk_gate_poll();
  CHECK(present && set_present_true == 2, "re-unlock: inserted again");
  CHECK(dev->read(10, b) && block_zero(b), "re-unlock: written block is gone");
  check_formatted("re-unlock");

  /* Console hide while unlocked: ejected and wiped, polls keep it out. */
  CHECK(dev->write(20, pattern), "write before hide");
  {
    uint32_t w = wipes;
    ramdisk_hide();
    CHECK(!present && wipes == w + 1 && disk_mem_zero(), "hide: absent and wiped");
  }
  ramdisk_gate_poll();
  CHECK(!present && set_present_true == 2, "hidden: poll does not re-insert");
  CHECK(strcmp(ramdisk_gate_state(), "hidden: console eject") == 0, "hidden: gate state text");
  /* As written, the block callbacks check only the vault state, not the gate. */
  CHECK(dev->read(20, b) && block_zero(b), "hidden but unlocked: read works and returns zeros");

  /* Show: re-inserted, freshly formatted. */
  CHECK(ramdisk_show(), "show while unlocked");
  CHECK(present && set_present_true == 3, "show: inserted");
  CHECK(strcmp(ramdisk_gate_state(), "shown: vault unlocked") == 0, "show: gate state text");
  check_formatted("show");

  /* Hide is a per-session override: it ends when the vault locks. */
  ramdisk_hide();
  fake_state = VAULT_LOCKED;
  ramdisk_gate_poll();
  CHECK(!present, "hidden then locked: absent");
  CHECK(!ramdisk_show() && !present, "show while locked: refused, still absent");
  fake_state = VAULT_UNLOCKED;
  ramdisk_gate_poll();
  CHECK(present && set_present_true == 4, "next unlock after hide: shown again");

  /* Hide while locked: the flag is cleared only by a poll that sees the vault locked.
   * The main loop polls continuously, so normally the next unlock shows the drive. */
  fake_state = VAULT_LOCKED;
  ramdisk_gate_poll();
  ramdisk_hide();
  ramdisk_gate_poll();                     /* locked poll: the override ends */
  fake_state = VAULT_UNLOCKED;
  ramdisk_gate_poll();
  CHECK(present && set_present_true == 5, "hide while locked + locked poll: shown at unlock");
  /* Edge (as coded): hide while locked and unlock with no poll in between keeps it hidden. */
  fake_state = VAULT_LOCKED;
  ramdisk_gate_poll();
  ramdisk_hide();
  fake_state = VAULT_UNLOCKED;
  ramdisk_gate_poll();
  CHECK(!present && set_present_true == 5, "hide while locked, unlock without a poll: stays hidden");
  CHECK(ramdisk_show() && present && set_present_true == 6, "show clears the override");

  /* State leaves UNLOCKED without the hook (e.g. a wipe): the next poll ejects and wipes. */
  CHECK(dev->write(30, pattern), "write before wipe");
  {
    uint32_t w = wipes;
    fake_state = VAULT_NONE;
    ramdisk_gate_poll();
    CHECK(!present && wipes == w + 1 && disk_mem_zero(), "vault gone: poll ejects and wipes");
    fake_state = VAULT_UNLOCKED;
    CHECK(dev->read(30, b) && block_zero(b), "vault gone: written block is gone");
    fake_state = VAULT_LOCKED;
  }

  /* Medium reported present by USB while locked (not inserted by the gate): ejected. */
  usb_msc_set_present(true);
  {
    uint32_t f = set_present_false;
    ramdisk_gate_poll();
    CHECK(!present && set_present_false == f + 1, "stray present while locked: ejected");
  }

  printf("ramdisk: %s (%d checks, %d failures)\n", failures ? "FAILED" : "ok", checks, failures);
  return failures ? 1 : 0;
}
