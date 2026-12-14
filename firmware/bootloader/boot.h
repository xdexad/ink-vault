/* InkVault bootloader: shared declarations. See boot_image.h for the flash layout and the image format. */
#ifndef BOOT_H
#define BOOT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "boot_image.h"

#ifndef BOOT_VERSION          /* a test build may set another (cmake -DINKVAULT_BOOT_VERSION=n) */
#define BOOT_VERSION  3u     /* 3: the update commands parsed without libc (1.5.0) */
#endif

/* boot_flash.c: bank 1 from the manifest page on; the bootloader's own pages and bank 2 are refused. */
bool bf_erase(uint32_t addr);
bool bf_program(uint32_t addr, const void *data, size_t len);   /* len: multiple of 16 */

/* boot_verify.c (HASH and PKA peripherals) */
bool bv_sha256(const void *data, size_t len, uint8_t out[32]);
bool bv_p256_verify(const uint8_t pub[65], const uint8_t hash[32], const uint8_t r[32], const uint8_t s[32]);
void bv_off(void);                         /* peripherals back to their reset state */
/* index of the trusted key with this id, or -1 */
int bv_key_index(const uint8_t id[8]);
const uint8_t *bv_key(int index);
/* Checks a manifest (signature, layout, development policy). NULL = good, else a short reason. */
const char *bv_manifest(const iv_manifest_t *m, int *key_index);
/* The installed application: manifest and image hash. */
bool bv_installed(int *key_index);
bool boot_is_dev(void);

/* boot_usb.c: CDC-ACM serial port, polled. */
bool busb_start(void);
void busb_poll(void);
bool busb_configured(void);

/* A flash word whose program or erase was cut off (power lost) can carry a double ECC error, which raises an NMI
 * on every read. Code that reads a page it may erase sets boot_ecc_page to that page; the NMI handler
 * (boot_vectors.c) then erases the page and restarts: a torn manifest becomes "no firmware" (update mode), a torn
 * floor page "no floor recorded", instead of a device that stops at every start. 0 = no such page. */
extern volatile uint32_t boot_ecc_page;

/* boot_floor.c: lowest version a release bootloader still takes (anti-rollback; 0 = none recorded) */
uint32_t floor_get(void);
bool floor_raise(uint32_t version);           /* records `version` when it is above the floor */
bool busb_line_changed(void);                  /* since the last call: the host opened or closed the port */
size_t busb_read(uint8_t *buf, size_t max);   /* bytes received so far (one packet at most) */
void busb_write(const void *data, size_t len); /* waits until sent (or the port goes away) */
void busb_stop(void);

/* boot_update.c */
void update_mode(bool requested);

/* boot_main.c */
uint32_t boot_ms(void);
void boot_led(int red, int blue);   /* -1 = unchanged */
void boot_reset(void);

#endif /* BOOT_H */
