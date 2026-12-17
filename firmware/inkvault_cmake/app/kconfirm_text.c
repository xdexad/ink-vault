/* The kernel's own words for an armed confirmation (kconfirm.h): two lines of at most 16
 * characters, built from the operation and the value it binds to. Kernel object: it reads the
 * entry title from the vault itself, so the band names the entry the kernel will act on. */
#if INKVAULT_FIDO
#include "fido_auth.h"
#endif
#include "kconfirm.h"

#include <string.h>

#include "bootupd.h"
#include "ccid/piv.h"
#include "../../bootloader/boot_image.h"
#include "entries.h"
#include "rtc_clock.h"

typedef struct {
  char *s;
  uint32_t n;
} line_t;

static void put(line_t *l, const char *t)
{
  while (*t != '\0' && l->n < KCONFIRM_LINE) l->s[l->n++] = *t++;
  l->s[l->n] = '\0';
}

static void put_num(line_t *l, uint32_t v, uint32_t digits)
{
  char d[10];
  uint32_t k = 0;
  do {
    d[k++] = (char)('0' + v % 10u);
    v /= 10u;
  } while ((v != 0u || k < digits) && k < sizeof(d));
  char out[11];
  for (uint32_t i = 0; i < k; i++) out[i] = d[k - 1u - i];
  out[k] = '\0';
  put(l, out);
}

/* "off", "30s", "10m" */
static void put_period(line_t *l, uint32_t s)
{
  if (s == 0u) {
    put(l, "off");
  } else if (s < 60u) {
    put_num(l, s, 1u);
    put(l, "s");
  } else {
    put_num(l, s / 60u, 1u);
    put(l, "m");
  }
}

/* The entry title as stored, cut to the line ("~" marks the cut); printable ASCII only (the band
 * font); "entry <id>" if it cannot be read. */
static void put_title(line_t *l, uint32_t id)
{
  char t[128];
  uint16_t len = 0;
  if (id == 0u) {
    put(l, "a new entry");
    return;
  }
  if (id >= VLOG_ID_ENTRY_END || entry_field((uint16_t)id, FIELD_TITLE, t, sizeof(t) - 1u, &len) != VLOG_OK ||
      len == 0u) {
    put(l, "entry ");
    put_num(l, id, 1u);
    return;
  }
  for (uint16_t i = 0; i < len; i++) {
    if (t[i] < 0x20 || t[i] > 0x7E) t[i] = '?';
  }
  if (len > KCONFIRM_LINE) {
    len = KCONFIRM_LINE;
    t[KCONFIRM_LINE - 1u] = '~';
  }
  t[len] = '\0';
  put(l, t);
}

void kconfirm_describe(uint32_t op, uint32_t arg, char l1[KCONFIRM_LINE + 1u], char l2[KCONFIRM_LINE + 1u])
{
  line_t a = { l1, 0 }, b = { l2, 0 };
  l1[0] = l2[0] = '\0';
  switch ((kc_op_t)op) {
    case KC_OP_DFU:
      put(&a, "UPDATE FIRMWARE");
      put(&b, "signed file only");
      break;
    case KC_OP_BOOTUPD: {                    /* the staged file's version, read from flash by the kernel */
      const iv_manifest_t *m = (const iv_manifest_t *)BOOTUPD_STAGE;
      const iv_boot_info_t *cur = (const iv_boot_info_t *)(IV_BOOT_BASE + IV_BOOT_INFO_OFS);
      put(&a, "NEW BOOTLOADER");
      put(&b, "v");
      put_num(&b, cur->magic == IV_BOOT_INFO_MAGIC ? cur->version : 0u, 1u);
      put(&b, " -> v");
      put_num(&b, m->version, 1u);
      put(&b, arg == bootupd_arg() ? "" : " ?");
      break;
    }
    case KC_OP_TIME: {
      rtc_datetime_t dt;
      rtc_unix_to_datetime(arg, &dt);
      put(&a, "SET CLOCK (UTC)");
      put_num(&b, dt.year, 4u); put(&b, "-"); put_num(&b, dt.month, 2u); put(&b, "-"); put_num(&b, dt.day, 2u);
      put(&b, " "); put_num(&b, dt.hour, 2u); put(&b, ":"); put_num(&b, dt.min, 2u);
      break;
    }
    case KC_OP_PAIR:
      put(&a, "PAIR A COMPUTER");
      put(&b, "compare the code");
      break;
    case KC_OP_DELETE:
      put(&a, "DELETE");
      put_title(&b, arg);
      break;
    case KC_OP_CHANGE:
      put(&a, "SAVE CHANGES TO");
      put_title(&b, arg);
      break;
    case KC_OP_RESTORE:
      put(&a, arg == 1u ? "MERGE BACKUP" : "RESTORE BACKUP");
      put(&b, arg == 1u ? "adds new entries" : "replaces entries");
      break;
    case KC_OP_PIV: {                         /* PIV_CONFIRM_ARG: the operation and the slot */
      static const char hex[] = "0123456789ABCDEF";
      char sl[5] = { ' ', hex[(arg >> 12) & 15u], hex[(arg >> 8) & 15u], 0, 0 };
      const char *t2;
      switch (arg & 0xFFu) {
        case PIV_OP_SIGN:     put(&a, "PIV SIGN");  t2 = "use the card key"; break;
        case PIV_OP_ECDH:     put(&a, "PIV DECRYPT"); t2 = "use the card key"; break;
        case PIV_OP_GENERATE: put(&a, "NEW PIV KEY"); t2 = "old key is lost"; break;
        case PIV_OP_CERT:     put(&a, "PIV CERT");  t2 = "new certificate"; break;
        case PIV_OP_PIN:      put(&a, "PIV PIN");   t2 = "change the PIN"; sl[0] = 0; break;
        case PIV_OP_PUK:      put(&a, "PIV PUK");   t2 = "change the PUK"; sl[0] = 0; break;
        case PIV_OP_UNBLOCK:  put(&a, "PIV PIN");   t2 = "unblock, new PIN"; sl[0] = 0; break;
        case PIV_OP_PINRESET: put(&a, "PIV PIN+PUK"); t2 = "back to default"; sl[0] = 0; break;
        default:              put(&a, "SMART CARD"); t2 = "use the card key"; sl[0] = 0; break;
      }
      put(&a, sl);
      put(&b, t2);
      break;
    }
#if INKVAULT_FIDO
    case KC_OP_FIDO: {                       /* "SIGN IN" / "NEW PASSKEY" + the site, from the kernel's request */
      char t1[KCONFIRM_LINE + 1u], t2[KCONFIRM_LINE + 1u];
      fido_band(arg, t1, t2, sizeof(t1));
      put(&a, t1);
      put(&b, t2);
      break;
    }
#endif
    case KC_OP_SETTINGS:
      put(&a, (arg >> 17) & 1u ? "WEAKER +PC TEXT" : "WEAKER SETTINGS");
      put(&b, "lock ");                      /* "lock 10m usb off": both values that will be stored */
      put_period(&b, arg & 0xFFFFu);
      put(&b, (arg >> 16) & 1u ? " usb on" : " usb off");
      break;
    default:
      put(&a, "CONFIRM");
      break;
  }
}
