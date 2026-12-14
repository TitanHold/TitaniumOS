/*
 * Userspace ASan/UBSan + libFuzzer harness mirroring kernel patch:
 *   kernel/patches/0003-drm-simpledrm-hyperv-cursor.patch
 */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define HYPERV_CURSOR_MAX_DIM 128U
#define FUZZ_MAX_FB_W         256U
#define FUZZ_MAX_FB_H         256U

typedef uint8_t  u8;
typedef uint32_t u32;

struct drm_rect {
    int x1, y1, x2, y2;
};

struct hyperv_cursor_sim {
    u32 *vram;
    u8 *shadow_fb;
    size_t fb_size;
    size_t shadow_fb_size;
    u32 fb_width;
    u32 fb_height;
    u32 fb_pitch;
    int screen_depth;
    bool cursor_visible;
    bool cursor_drawn;
    int cursor_x;
    int cursor_y;
    u32 cursor_w;
    u32 cursor_h;
    int drawn_x;
    int drawn_y;
    u32 drawn_w;
    u32 drawn_h;
    u32 cursor_argb[HYPERV_CURSOR_MAX_DIM * HYPERV_CURSOR_MAX_DIM];
    u32 cursor_under[HYPERV_CURSOR_MAX_DIM * HYPERV_CURSOR_MAX_DIM];
    u32 cursor_line[HYPERV_CURSOR_MAX_DIM];
};

static inline int min_i(int a, int b) { return a < b ? a : b; }
static inline int max_i(int a, int b) { return a > b ? a : b; }
static inline u32 min_u32(u32 a, u32 b) { return a < b ? a : b; }
static inline bool drm_rect_visible(const struct drm_rect *r) {
    return r->x2 > r->x1 && r->y2 > r->y1;
}

static u32 hyperv_blend_argb8888(u32 dst, u32 src) {
    u32 a = src >> 24;
    if (a == 0) return dst;
    if (a == 255) return src | 0xff000000U;

    u32 inv = 255U - a;
    u32 r = min_u32(255U, ((src >> 16) & 0xffU) + ((((dst >> 16) & 0xffU) * inv + 127U) / 255U));
    u32 g = min_u32(255U, ((src >> 8) & 0xffU) + ((((dst >> 8) & 0xffU) * inv + 127U) / 255U));
    u32 b = min_u32(255U, (src & 0xffU) + (((dst & 0xffU) * inv + 127U) / 255U));
    return 0xff000000U | (r << 16) | (g << 8) | b;
}

static void hyperv_rect_union(struct drm_rect *dst, const struct drm_rect *src) {
    if (drm_rect_visible(dst)) {
        dst->x1 = min_i(dst->x1, src->x1);
        dst->y1 = min_i(dst->y1, src->y1);
        dst->x2 = max_i(dst->x2, src->x2);
        dst->y2 = max_i(dst->y2, src->y2);
    } else {
        *dst = *src;
    }
}

static void hyperv_cursor_restore_locked(struct hyperv_cursor_sim *hv,
                                         struct drm_rect *dirty) {
    struct drm_rect r;
    u32 y;

    if (!hv->cursor_drawn || hv->screen_depth != 32 ||
        hv->fb_pitch == 0 || hv->fb_width == 0 || hv->fb_height == 0 ||
        hv->drawn_w == 0 || hv->drawn_h == 0) {
        hv->cursor_drawn = false;
        return;
    }

    for (y = 0; y < hv->drawn_h; y++) {
        int py = hv->drawn_y + (int)y;
        size_t row_bytes = (size_t)hv->drawn_w * 4U;
        size_t off;

        if (py < 0 || (u32)py >= hv->fb_height ||
            hv->drawn_x < 0 || (u32)hv->drawn_x + hv->drawn_w > hv->fb_width)
            continue;

        off = (size_t)py * hv->fb_pitch + (size_t)hv->drawn_x * 4U;
        if (hv->fb_size && off + row_bytes > hv->fb_size)
            continue;

        if (hv->shadow_fb && off + row_bytes <= hv->shadow_fb_size)
            memcpy((u8 *)hv->vram + off, hv->shadow_fb + off, row_bytes);
        else
            memcpy((u8 *)hv->vram + off,
                   hv->cursor_under + (size_t)y * hv->drawn_w, row_bytes);
    }

    r.x1 = hv->drawn_x;
    r.y1 = hv->drawn_y;
    r.x2 = hv->drawn_x + (int)hv->drawn_w;
    r.y2 = hv->drawn_y + (int)hv->drawn_h;
    if (dirty) hyperv_rect_union(dirty, &r);
    hv->cursor_drawn = false;
}

static void hyperv_cursor_draw_locked(struct hyperv_cursor_sim *hv,
                                      struct drm_rect *dirty) {
    struct drm_rect r;
    int x0, y0, x1, y1, w, h;
    u32 src_x0, src_y0, row, col;

    if (!hv->cursor_visible || hv->screen_depth != 32 ||
        hv->fb_width == 0 || hv->fb_height == 0 || hv->fb_pitch == 0 ||
        hv->cursor_w == 0 || hv->cursor_h == 0 ||
        hv->cursor_w > HYPERV_CURSOR_MAX_DIM || hv->cursor_h > HYPERV_CURSOR_MAX_DIM)
        return;

    int64_t cx = (int64_t)hv->cursor_x;
    int64_t cy = (int64_t)hv->cursor_y;
    int64_t x0_s = cx > 0 ? cx : 0;
    int64_t y0_s = cy > 0 ? cy : 0;
    int64_t x1_s = cx + (int64_t)hv->cursor_w;
    int64_t y1_s = cy + (int64_t)hv->cursor_h;
    if (x1_s > (int64_t)hv->fb_width) x1_s = (int64_t)hv->fb_width;
    if (y1_s > (int64_t)hv->fb_height) y1_s = (int64_t)hv->fb_height;
    if (x1_s <= x0_s || y1_s <= y0_s)
        return;
    x0 = (int)x0_s;
    y0 = (int)y0_s;
    x1 = (int)x1_s;
    y1 = (int)y1_s;
    w = x1 - x0;
    h = y1 - y0;

    src_x0 = (u32)(x0_s - cx);
    src_y0 = (u32)(y0_s - cy);

    for (row = 0; row < (u32)h; row++) {
        size_t off = (size_t)(y0 + (int)row) * hv->fb_pitch + (size_t)x0 * 4U;
        size_t row_bytes = (size_t)w * 4U;
        u32 *under_row = hv->cursor_under + (size_t)row * (u32)w;
        const u32 *src_row = hv->cursor_argb +
                             (size_t)(src_y0 + row) * hv->cursor_w + src_x0;

        if (hv->fb_size && off + row_bytes > hv->fb_size)
            break;

        if (hv->shadow_fb && off + row_bytes <= hv->shadow_fb_size)
            memcpy(under_row, hv->shadow_fb + off, row_bytes);
        else
            memset(under_row, 0, row_bytes);

        for (col = 0; col < (u32)w; col++)
            hv->cursor_line[col] = hyperv_blend_argb8888(under_row[col], src_row[col]);
        memcpy((u8 *)hv->vram + off, hv->cursor_line, row_bytes);
    }

    hv->drawn_x = x0;
    hv->drawn_y = y0;
    hv->drawn_w = (u32)w;
    hv->drawn_h = (u32)h;
    hv->cursor_drawn = true;

    r.x1 = x0;
    r.y1 = y0;
    r.x2 = x1;
    r.y2 = y1;
    if (dirty) hyperv_rect_union(dirty, &r);
}

int titaniumos_fuzz_self_test(void) {
    struct hyperv_cursor_sim *hv = calloc(1, sizeof(*hv));
    assert(hv != NULL);
    hv->fb_width = 128;
    hv->fb_height = 96;
    hv->fb_pitch = 128U * 4U;
    hv->fb_size = (size_t)hv->fb_height * hv->fb_pitch;
    hv->shadow_fb_size = hv->fb_size;
    hv->screen_depth = 32;
    hv->vram = malloc(hv->fb_size);
    hv->shadow_fb = malloc(hv->shadow_fb_size);
    assert(hv->vram && hv->shadow_fb);

    for (size_t i = 0; i < hv->fb_size / 4U; i++) {
        ((u32 *)hv->shadow_fb)[i] = 0xff112233U;
        hv->vram[i] = 0xff112233U;
    }
    for (u32 i = 0; i < 32U * 32U; i++) {
        hv->cursor_argb[i] = 0x80ff0000U;
    }

    /* Draw partially off-screen on bottom-right edge, verify blend + exact restore */
    hv->cursor_visible = true;
    hv->cursor_x = 112;
    hv->cursor_y = 80;
    hv->cursor_w = 32;
    hv->cursor_h = 32;

    struct drm_rect dirty = {0};
    hyperv_cursor_draw_locked(hv, &dirty);
    assert(hv->cursor_drawn);
    assert(hv->drawn_w == 16 && hv->drawn_h == 16);
    assert(hv->vram[80 * 128 + 112] != 0xff112233U);

    memset(&dirty, 0, sizeof(dirty));
    hyperv_cursor_restore_locked(hv, &dirty);
    assert(!hv->cursor_drawn);
    assert(memcmp(hv->vram, hv->shadow_fb, hv->fb_size) == 0);

    free(hv->vram);
    free(hv->shadow_fb);
    free(hv);
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 16) return 0;

    struct hyperv_cursor_sim *hv = calloc(1, sizeof(*hv));
    if (!hv) return 0;

    hv->fb_width = (u32)(data[0] % (FUZZ_MAX_FB_W - 1)) + 1U;
    hv->fb_height = (u32)(data[1] % (FUZZ_MAX_FB_H - 1)) + 1U;
    hv->fb_pitch = hv->fb_width * 4U;
    hv->fb_size = (size_t)hv->fb_height * hv->fb_pitch;
    hv->shadow_fb_size = hv->fb_size;
    hv->screen_depth = (data[2] & 1U) ? 32 : 16;

    hv->vram = malloc(hv->fb_size);
    hv->shadow_fb = (data[2] & 2U) ? malloc(hv->shadow_fb_size) : NULL;
    if (!hv->vram) {
        free(hv->shadow_fb);
        free(hv);
        return 0;
    }
    memset(hv->vram, 0x24, hv->fb_size);
    if (hv->shadow_fb) memset(hv->shadow_fb, 0x24, hv->shadow_fb_size);

    for (u32 i = 0; i < HYPERV_CURSOR_MAX_DIM * HYPERV_CURSOR_MAX_DIM; i++) {
        hv->cursor_argb[i] = (u32)(data[(i + 3) % size]) * 0x01010101U;
    }

    size_t pos = 3;
    while (pos + 7 <= size) {
        int16_t cx_raw = 0, cy_raw = 0;
        memcpy(&cx_raw, data + pos, 2);
        memcpy(&cy_raw, data + pos + 2, 2);
        /* Scale within realistic [-256, 384] range plus extreme S16 values */
        int cx = (data[pos + 6] & 0x80U) ? (int)cx_raw : (int)(cx_raw % 512);
        int cy = (data[pos + 6] & 0x40U) ? (int)cy_raw : (int)(cy_raw % 512);
        u32 cw = (u32)(data[pos + 4] % (HYPERV_CURSOR_MAX_DIM + 1U));
        u32 ch = (u32)(data[pos + 5] % (HYPERV_CURSOR_MAX_DIM + 1U));
        uint8_t op = data[pos + 6] & 0x03U;
        pos += 7;

        struct drm_rect dirty = {0};
        hyperv_cursor_restore_locked(hv, &dirty);
        if (op == 0) {
            hv->cursor_visible = false;
        } else {
            hv->cursor_visible = true;
            hv->cursor_x = cx;
            hv->cursor_y = cy;
            hv->cursor_w = cw;
            hv->cursor_h = ch;
            hyperv_cursor_draw_locked(hv, &dirty);
        }
    }

    free(hv->vram);
    free(hv->shadow_fb);
    free(hv);
    return 0;
}
