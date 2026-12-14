/* HOST_PAGE request parser (host_page.h). */
#include "host_page.h"

#include <string.h>

/* len bytes of printable ASCII from p[*i] into dst (NUL terminated). */
static bool take_text(const uint8_t *p, uint16_t len, uint16_t *i, uint8_t n, char *dst)
{
  if ((uint32_t)*i + n > len) return false;
  for (uint8_t k = 0; k < n; k++) {
    uint8_t c = p[*i + k];
    if (c < 0x20u || c > 0x7Eu) return false;
    dst[k] = (char)c;
  }
  dst[n] = '\0';
  *i = (uint16_t)(*i + n);
  return true;
}

host_page_result_t host_page_parse(const uint8_t *p, uint16_t len, host_page_t *out)
{
  memset(out, 0, sizeof(*out));
  if (len < 3u) return HOST_PAGE_ERR_LENGTH;
  if (p[0] != HOST_PAGE_VERSION) return HOST_PAGE_ERR_VALUE;
  uint8_t flags = p[1];
  if ((flags & ~(HOST_PAGE_F_NOTE | HOST_PAGE_F_CLEAR)) != 0u ||
      flags == (HOST_PAGE_F_NOTE | HOST_PAGE_F_CLEAR)) return HOST_PAGE_ERR_VALUE;
  if (p[2] > HOST_PAGE_GAUGES) return HOST_PAGE_ERR_VALUE;
  out->flags = flags;
  out->n = p[2];
  uint16_t i = 3;
  for (uint8_t g = 0; g < out->n; g++) {
    if ((uint32_t)i + 2u > len) return HOST_PAGE_ERR_LENGTH;
    uint8_t pct = p[i], ll = p[i + 1u];
    if (pct > 100u && pct != HOST_PAGE_NO_BAR) return HOST_PAGE_ERR_VALUE;
    if (ll < 1u || ll > HOST_PAGE_LABEL) return HOST_PAGE_ERR_VALUE;
    i = (uint16_t)(i + 2u);
    out->g[g].pct = pct;
    if (!take_text(p, len, &i, ll, out->g[g].label)) return (uint32_t)i + ll > len ? HOST_PAGE_ERR_LENGTH
                                                                                     : HOST_PAGE_ERR_VALUE;
    if (i >= len) return HOST_PAGE_ERR_LENGTH;
    uint8_t tl = p[i++];
    if (tl > HOST_PAGE_TEXT) return HOST_PAGE_ERR_VALUE;
    if (!take_text(p, len, &i, tl, out->g[g].text)) return (uint32_t)i + tl > len ? HOST_PAGE_ERR_LENGTH
                                                                                    : HOST_PAGE_ERR_VALUE;
  }
  if (flags & HOST_PAGE_F_NOTE) {
    if (i >= len) return HOST_PAGE_ERR_LENGTH;
    uint8_t nl = p[i++];
    if (nl < 1u || nl > HOST_PAGE_NOTE) return HOST_PAGE_ERR_VALUE;
    if (!take_text(p, len, &i, nl, out->note)) return (uint32_t)i + nl > len ? HOST_PAGE_ERR_LENGTH
                                                                               : HOST_PAGE_ERR_VALUE;
  }
  if (i != len) return HOST_PAGE_ERR_LENGTH;
  return HOST_PAGE_OK;
}
