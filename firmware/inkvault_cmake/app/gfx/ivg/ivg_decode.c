/* See ivg_decode.h. */
#include "ivg_decode.h"

#include <string.h>

#define FLAG_RED        0x01u
#define FLAG_MASK       0x02u
#define FLAG_PACKBITS   0x04u
#define FLAG_HEATSHRINK 0x08u

static uint16_t rd16(const uint8_t *p) { return (uint16_t)(p[0] | (p[1] << 8)); }
static uint32_t rd32(const uint8_t *p)
{
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

/* ------------------------------------------------------------------ heatshrink */

typedef struct {
  const uint8_t *in;
  size_t bits_total;
  size_t pos;
} bitreader_t;

static int get_bits(bitreader_t *br, unsigned count, unsigned *value)
{
  unsigned v = 0;
  if (br->pos + count > br->bits_total) {
    return 0;
  }
  for (unsigned i = 0; i < count; i++) {
    size_t p = br->pos++;
    v = (v << 1) | ((br->in[p >> 3] >> (7u - (p & 7u))) & 1u);
  }
  *value = v;
  return 1;
}

int ivg_heatshrink_decode(const uint8_t *in, size_t in_len, uint8_t *out, size_t out_len,
                          unsigned window_bits, unsigned lookahead_bits)
{
  bitreader_t br = { in, in_len * 8u, 0 };
  size_t o = 0;
  while (o < out_len) {
    unsigned tag, v;
    if (!get_bits(&br, 1, &tag)) {
      break;
    }
    if (tag) {                                   /* literal */
      if (!get_bits(&br, 8, &v)) {
        break;
      }
      out[o++] = (uint8_t)v;
    } else {                                     /* back-reference */
      unsigned off, cnt;
      if (!get_bits(&br, window_bits, &off) || !get_bits(&br, lookahead_bits, &cnt)) {
        break;
      }
      off += 1u;
      cnt += 1u;
      if (off > o) {
        return IVG_ERR_FORMAT;
      }
      while (cnt-- && o < out_len) {
        out[o] = out[o - off];
        o++;
      }
    }
  }
  return (int)o;
}

/* ------------------------------------------------------------------ planes */

static int packbits_decode(const uint8_t *in, size_t in_len, uint8_t *out, size_t out_len)
{
  size_t i = 0, o = 0;
  while (o < out_len && i < in_len) {
    uint8_t h = in[i++];
    if (h < 128u) {
      size_t n = (size_t)h + 1u;
      if (i + n > in_len || o + n > out_len) {
        return IVG_ERR_FORMAT;
      }
      memcpy(out + o, in + i, n);
      i += n;
      o += n;
    } else if (h > 128u) {
      size_t n = 257u - h;
      if (i >= in_len || o + n > out_len) {
        return IVG_ERR_FORMAT;
      }
      memset(out + o, in[i++], n);
      o += n;
    }
  }
  return (o == out_len) ? IVG_OK : IVG_ERR_FORMAT;
}

/* Decode n_planes planes of plane_size bytes each into scratch. */
static ivg_status_t decode_planes(const ivg_target_t *t, uint8_t flags, uint8_t hs_params,
                                  const uint8_t *src, size_t src_len, size_t plane_size,
                                  unsigned n_planes)
{
  size_t need = plane_size * n_planes;
  if (need > t->scratch_size) {
    return IVG_ERR_SCRATCH;
  }
  if (flags & FLAG_HEATSHRINK) {
    unsigned w = hs_params >> 4, l = hs_params & 15u;
    if (!w) {
      w = 8; l = 4;
    }
    int got = ivg_heatshrink_decode(src, src_len, t->scratch, need, w, l);
    return (got == (int)need) ? IVG_OK : IVG_ERR_FORMAT;
  }
  if (flags & FLAG_PACKBITS) {
    size_t p = 0;
    for (unsigned k = 0; k < n_planes; k++) {
      if (p + 2u > src_len) {
        return IVG_ERR_FORMAT;
      }
      size_t ln = rd16(src + p);
      p += 2u;
      if (p + ln > src_len || packbits_decode(src + p, ln, t->scratch + k * plane_size, plane_size) != IVG_OK) {
        return IVG_ERR_FORMAT;
      }
      p += ln;
    }
    return IVG_OK;
  }
  if (src_len < need) {
    return IVG_ERR_FORMAT;
  }
  memcpy(t->scratch, src, need);
  return IVG_OK;
}

static ivg_colour_t map_red(const ivg_target_t *t, int sx, int sy)
{
  switch (t->red) {
    case IVG_RED_DITHER25: return ((sx & 1) == 0 && (sy & 1) == 0) ? IVG_BLACK : IVG_WHITE;
    case IVG_RED_DITHER50: return (((sx + sy) & 1) == 0) ? IVG_BLACK : IVG_WHITE;
    case IVG_RED_AS_WHITE: return IVG_WHITE;
    case IVG_RED_AS_BLACK: return IVG_BLACK;
    default:               return IVG_RED;
  }
}

/* Draw decoded planes (in scratch) of a w x h rectangle located at (rx, ry) inside the sprite.
 * Pixels inside the exclusion rectangle (ex, ey, ew, eh; sprite coordinates) are skipped. */
static void draw_planes(const ivg_target_t *t, uint8_t flags, int ox, int oy, int rx, int ry,
                        unsigned w, unsigned h, int ex, int ey, unsigned ew, unsigned eh)
{
  size_t stride = (w + 7u) / 8u;
  size_t plane = stride * h;
  const uint8_t *ink = t->scratch;
  const uint8_t *red = (flags & FLAG_RED) ? t->scratch + plane : NULL;
  const uint8_t *mask = (flags & FLAG_MASK) ? t->scratch + plane * ((flags & FLAG_RED) ? 2u : 1u) : NULL;

  for (unsigned j = 0; j < h; j++) {
    for (unsigned i = 0; i < w; i++) {
      size_t k = j * stride + (i >> 3);
      uint8_t bit = (uint8_t)(0x80u >> (i & 7u));
      int sx = rx + (int)i, sy = ry + (int)j;
      if (ew && sx >= ex && sx < ex + (int)ew && sy >= ey && sy < ey + (int)eh) {
        continue;
      }
      if (mask && !(mask[k] & bit)) {
        continue;                                  /* transparent */
      }
      ivg_colour_t c;
      if (red && (red[k] & bit)) {
        c = map_red(t, sx, sy);
      } else {
        c = (ink[k] & bit) ? IVG_BLACK : IVG_WHITE;
      }
      t->pixel(t->ctx, ox + sx, oy + sy, c);
    }
  }
}

/* ------------------------------------------------------------------ IVI */

static unsigned plane_count(uint8_t flags)
{
  return 1u + ((flags & FLAG_RED) ? 1u : 0u) + ((flags & FLAG_MASK) ? 1u : 0u);
}

ivg_status_t ivg_image_size(const uint8_t *data, size_t len, uint16_t *w, uint16_t *h)
{
  if (len < 12u || memcmp(data, "IVI1", 4) != 0) {
    return IVG_ERR_FORMAT;
  }
  *w = rd16(data + 4);
  *h = rd16(data + 6);
  return IVG_OK;
}

ivg_status_t ivg_image_draw(const ivg_target_t *t, const uint8_t *data, size_t len, int x, int y)
{
  uint16_t w, h;
  ivg_status_t r = ivg_image_size(data, len, &w, &h);
  if (r != IVG_OK) {
    return r;
  }
  uint8_t flags = data[8];
  size_t plane = ((w + 7u) / 8u) * (size_t)h;
  r = decode_planes(t, flags, data[9], data + 12, len - 12u, plane, plane_count(flags));
  if (r != IVG_OK) {
    return r;
  }
  draw_planes(t, flags, x, y, 0, 0, w, h, 0, 0, 0, 0);
  return IVG_OK;
}

/* ------------------------------------------------------------------ IVA */

ivg_status_t ivg_anim_info(const uint8_t *data, size_t len, ivg_anim_info_t *info)
{
  if (len < 16u || memcmp(data, "IVA1", 4) != 0) {
    return IVG_ERR_FORMAT;
  }
  info->width = rd16(data + 4);
  info->height = rd16(data + 6);
  info->frames = data[8];
  info->steps = data[9];
  info->refresh = data[11];
  info->anchor_x = data[12];
  info->anchor_y = data[13];
  info->loop = data[14];
  if (len < 16u + info->frames * 12u + info->steps * 4u) {
    return IVG_ERR_FORMAT;
  }
  return IVG_OK;
}

ivg_status_t ivg_anim_step(const uint8_t *data, size_t len, unsigned step, uint8_t *frame,
                           uint16_t *duration_ms)
{
  ivg_anim_info_t info;
  ivg_status_t r = ivg_anim_info(data, len, &info);
  if (r != IVG_OK) {
    return r;
  }
  if (step >= info.steps) {
    return IVG_ERR_RANGE;
  }
  const uint8_t *p = data + 16u + info.frames * 12u + step * 4u;
  *frame = p[0];
  *duration_ms = rd16(p + 2);
  return IVG_OK;
}

typedef struct {
  uint32_t off;
  uint16_t size;
  uint8_t x, y, w, h;
} frame_rec_t;

static frame_rec_t frame_rec(const uint8_t *data, unsigned i)
{
  const uint8_t *p = data + 16u + i * 12u;
  frame_rec_t f = { rd32(p), rd16(p + 4), p[6], p[7], p[8], p[9] };
  return f;
}

static ivg_status_t draw_frame_rec(const ivg_target_t *t, const uint8_t *data, size_t len, frame_rec_t f,
                                   int x, int y, const frame_rec_t *exclude)
{
  uint8_t flags = data[10];
  if (!f.w || !f.h) {
    return IVG_OK;
  }
  if ((size_t)f.off + f.size > len) {
    return IVG_ERR_FORMAT;
  }
  size_t plane = ((f.w + 7u) / 8u) * (size_t)f.h;
  ivg_status_t r = decode_planes(t, flags, data[15], data + f.off, f.size, plane, plane_count(flags));
  if (r != IVG_OK) {
    return r;
  }
  if (exclude) {
    draw_planes(t, flags, x, y, f.x, f.y, f.w, f.h, exclude->x, exclude->y, exclude->w, exclude->h);
  } else {
    draw_planes(t, flags, x, y, f.x, f.y, f.w, f.h, 0, 0, 0, 0);
  }
  return IVG_OK;
}

ivg_status_t ivg_anim_draw(const ivg_target_t *t, const uint8_t *data, size_t len, unsigned frame,
                           int x, int y)
{
  ivg_anim_info_t info;
  ivg_status_t r = ivg_anim_info(data, len, &info);
  if (r != IVG_OK) {
    return r;
  }
  if (frame >= info.frames) {
    return IVG_ERR_RANGE;
  }
  frame_rec_t key = frame_rec(data, 0);
  if (frame == 0) {
    return draw_frame_rec(t, data, len, key, x, y, NULL);
  }
  frame_rec_t patch = frame_rec(data, frame);
  r = draw_frame_rec(t, data, len, key, x, y, patch.w ? &patch : NULL);
  if (r != IVG_OK) {
    return r;
  }
  return draw_frame_rec(t, data, len, patch, x, y, NULL);
}
