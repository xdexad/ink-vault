/* FAT12 RAM disk, see ramdisk.h.
 *
 * Layout (512-byte sectors): 0 boot sector, 1-2 FATs, 3 root directory
 * (16 entries), 4.. data (cluster 2 = sector 4, 1 sector per cluster). */
#include "ramdisk.h"

#include <string.h>

#include "main.h"

#define SECTORS_PER_FAT 1u
#define ROOT_SECTOR     3u
#define DATA_SECTOR     4u
#define FAT_DATE        ((uint16_t)(((2026u - 1980u) << 9) | (11u << 5) | 23u))
#define FAT_TIME        ((uint16_t)(12u << 11))

static uint8_t disk[RAMDISK_BLOCKS * MSC_BLOCK_SIZE] __attribute__((aligned(4)));

static const char readme[] =
  "InkVault test drive\r\n"
  "===================\r\n"
  "\r\n"
  "This 64 KB drive is a RAM disk inside the InkVault firmware (v0.5).\r\n"
  "It is read-only by default; 'msc rw' on the console allows writing.\r\n"
  "Everything written here is lost at reset.\r\n"
  "\r\n"
  "Later this drive shows exported vault files (VPN profiles, certificates)\r\n"
  "and appears only while the device is unlocked.\r\n";

static void put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void put32(uint8_t *p, uint32_t v) { put16(p, (uint16_t)v); put16(p + 2, (uint16_t)(v >> 16)); }

static void dir_entry(uint8_t *e, const char name11[11], uint8_t attr, uint16_t cluster, uint32_t size)
{
  memcpy(e, name11, 11);
  e[11] = attr;
  put16(&e[14], FAT_TIME);   /* creation */
  put16(&e[16], FAT_DATE);
  put16(&e[18], FAT_DATE);   /* last access */
  put16(&e[22], FAT_TIME);   /* write */
  put16(&e[24], FAT_DATE);
  put16(&e[26], cluster);
  put32(&e[28], size);
}

static void format(void)
{
  memset(disk, 0, sizeof(disk));
  const uint32_t *uid = (const uint32_t *)UID_BASE;

  uint8_t *b = disk;
  b[0] = 0xEB; b[1] = 0x3C; b[2] = 0x90;
  memcpy(&b[3], "MSDOS5.0", 8);
  put16(&b[11], MSC_BLOCK_SIZE);
  b[13] = 1;                          /* sectors per cluster */
  put16(&b[14], 1);                   /* reserved sectors */
  b[16] = 2;                          /* FATs */
  put16(&b[17], 16);                  /* root entries */
  put16(&b[19], RAMDISK_BLOCKS);      /* total sectors */
  b[21] = 0xF8;                       /* media */
  put16(&b[22], SECTORS_PER_FAT);
  put16(&b[24], 32);                  /* sectors per track */
  put16(&b[26], 2);                   /* heads */
  b[36] = 0x80;                       /* drive number */
  b[38] = 0x29;                       /* extended boot signature */
  put32(&b[39], uid[0] ^ uid[1] ^ uid[2]);   /* volume serial */
  memcpy(&b[43], "INKVAULT   ", 11);
  memcpy(&b[54], "FAT12   ", 8);
  b[510] = 0x55; b[511] = 0xAA;

  /* FAT12: media + EOC for clusters 0/1, README in cluster 2 (EOC 0xFFF). */
  for (uint32_t f = 0; f < 2u; f++) {
    uint8_t *fat = disk + (1u + f) * MSC_BLOCK_SIZE;
    fat[0] = 0xF8; fat[1] = 0xFF; fat[2] = 0xFF;
    fat[3] = 0xFF; fat[4] = 0x0F;      /* cluster 2 = 0xFFF, cluster 3 = 0 */
  }

  uint8_t *root = disk + ROOT_SECTOR * MSC_BLOCK_SIZE;
  dir_entry(&root[0], "INKVAULT   ", 0x08, 0, 0);                         /* volume label */
  dir_entry(&root[32], "README  TXT", 0x01, 2, sizeof(readme) - 1u);       /* read-only file */

  memcpy(disk + DATA_SECTOR * MSC_BLOCK_SIZE, readme, sizeof(readme) - 1u);
}

static bool rd(uint32_t lba, uint8_t *buf)
{
  if (lba >= RAMDISK_BLOCKS) return false;
  memcpy(buf, disk + lba * MSC_BLOCK_SIZE, MSC_BLOCK_SIZE);
  return true;
}

static bool wr(uint32_t lba, const uint8_t *buf)
{
  if (lba >= RAMDISK_BLOCKS) return false;
  memcpy(disk + lba * MSC_BLOCK_SIZE, buf, MSC_BLOCK_SIZE);
  return true;
}

static const msc_disk_t ramdisk = { RAMDISK_BLOCKS, rd, wr };

const msc_disk_t *ramdisk_init(void)
{
  format();
  return &ramdisk;
}
