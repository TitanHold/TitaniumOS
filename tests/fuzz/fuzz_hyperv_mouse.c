/*
 * Userspace ASan/UBSan + libFuzzer harness mirroring kernel patch:
 *   kernel/patches/0002-hid-hyperv-mouse-evdev.patch
 */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MOUSEVSC_REL_WIDTH  2048
#define MOUSEVSC_REL_HEIGHT 1536
#define MOUSEVSC_FP_SHIFT   8
#define MOUSEVSC_FP_SCALE   (1 << MOUSEVSC_FP_SHIFT)

typedef int32_t s32;
typedef int64_t s64;
typedef uint64_t u64;

struct hid_field_sim {
    s32 logical_minimum;
    s32 logical_maximum;
    uint32_t flags;
};

struct mousevsc_sim {
    bool have_abs_x;
    bool have_abs_y;
    bool synced_origin;
    bool have_pending_abs;
    s32 pending_dx;
    s32 pending_dy;
    s32 abs_x_min;
    s32 abs_x_max;
    s32 abs_y_min;
    s32 abs_y_max;
    u64 last_report_ms;
    s64 prev_fp_x;
    s64 prev_fp_y;
    s32 rem_fp_x;
    s32 rem_fp_y;
    s64 total_rel_x;
    s64 total_rel_y;
    s32 cur_x;
    s32 cur_y;
    uint64_t resync_count;
};

static inline s64 div64_s64_sim(s64 dividend, s64 divisor) {
    return dividend / divisor;
}

static inline s64 div_s64_rem_sim(s64 dividend, s32 divisor, s32 *remainder) {
    *remainder = (s32)(dividend % divisor);
    return dividend / divisor;
}

static s32 clamp_s64_to_s32(s64 val, s32 lo, s32 hi) {
    if (val < lo) return lo;
    if (val > hi) return hi;
    return (s32)val;
}

static s32 mousevsc_abs_to_rel(s32 value, const struct hid_field_sim *field,
                               s32 target_span, bool *have_prev,
                               s64 *prev_fp, s32 *rem_fp) {
    s64 min_val = field->logical_minimum;
    s64 max_val = field->logical_maximum;
    s64 span = max_val - min_val;
    s64 max_fp = (s64)target_span * MOUSEVSC_FP_SCALE;
    s64 target_fp;
    s64 delta_fp;

    if (span <= 0) {
        min_val = 0;
        span = 32767;
    }

    target_fp = div64_s64_sim(((s64)value - min_val) *
                              (s64)target_span * MOUSEVSC_FP_SCALE, span);
    if (target_fp < 0)
        target_fp = 0;
    else if (target_fp > max_fp)
        target_fp = max_fp;
    if (!*have_prev) {
        *prev_fp = target_fp;
        *have_prev = true;
        return 0;
    }

    delta_fp = (target_fp - *prev_fp) + *rem_fp;
    *prev_fp = target_fp;
    return (s32)div_s64_rem_sim(delta_fp, MOUSEVSC_FP_SCALE, rem_fp);
}

static s32 clamp_cur(s64 val, s32 limit) {
    if (val < 0) return 0;
    if (val > limit) return limit;
    return (s32)val;
}

static void mousevsc_emit_rel(struct mousevsc_sim *dev, s32 dx, s32 dy) {
    dev->total_rel_x += dx;
    dev->total_rel_y += dy;
    dev->cur_x = clamp_cur((s64)dev->cur_x + dx, MOUSEVSC_REL_WIDTH);
    dev->cur_y = clamp_cur((s64)dev->cur_y + dy, MOUSEVSC_REL_HEIGHT);
}

static void mousevsc_step_abs(struct mousevsc_sim *dev,
                              const struct hid_field_sim *fx, s32 vx,
                              const struct hid_field_sim *fy, s32 vy,
                              u64 now_ms) {
    s32 delta_x, delta_y;

    if (fx->flags & 0x04U) {
        mousevsc_emit_rel(dev, vx, 0);
    } else {
        if (!dev->have_abs_x) {
            dev->abs_x_min = fx->logical_minimum;
            dev->abs_x_max = fx->logical_maximum;
        }
        delta_x = mousevsc_abs_to_rel(vx, fx, MOUSEVSC_REL_WIDTH,
                                      &dev->have_abs_x,
                                      &dev->prev_fp_x, &dev->rem_fp_x);
        dev->pending_dx = clamp_s64_to_s32((s64)dev->pending_dx + delta_x,
                                           -MOUSEVSC_REL_WIDTH,
                                           MOUSEVSC_REL_WIDTH);
        dev->have_pending_abs = true;
    }

    if (fy->flags & 0x04U) {
        mousevsc_emit_rel(dev, 0, vy);
    } else {
        if (!dev->have_abs_y) {
            dev->abs_y_min = fy->logical_minimum;
            dev->abs_y_max = fy->logical_maximum;
        }
        delta_y = mousevsc_abs_to_rel(vy, fy, MOUSEVSC_REL_HEIGHT,
                                      &dev->have_abs_y,
                                      &dev->prev_fp_y, &dev->rem_fp_y);
        dev->pending_dy = clamp_s64_to_s32((s64)dev->pending_dy + delta_y,
                                           -MOUSEVSC_REL_HEIGHT,
                                           MOUSEVSC_REL_HEIGHT);
        dev->have_pending_abs = true;
    }

    if (dev->have_pending_abs && dev->have_abs_x && dev->have_abs_y) {
        s32 dx = dev->pending_dx;
        s32 dy = dev->pending_dy;
        dev->pending_dx = 0;
        dev->pending_dy = 0;
        dev->have_pending_abs = false;

        s32 rem_x_tmp = 0, rem_y_tmp = 0;
        s64 clamped_fp_x = dev->prev_fp_x;
        s64 clamped_fp_y = dev->prev_fp_y;
        s64 max_fp_x = (s64)MOUSEVSC_REL_WIDTH * MOUSEVSC_FP_SCALE;
        s64 max_fp_y = (s64)MOUSEVSC_REL_HEIGHT * MOUSEVSC_FP_SCALE;
        if (clamped_fp_x < 0) clamped_fp_x = 0;
        else if (clamped_fp_x > max_fp_x) clamped_fp_x = max_fp_x;
        if (clamped_fp_y < 0) clamped_fp_y = 0;
        else if (clamped_fp_y > max_fp_y) clamped_fp_y = max_fp_y;
        s32 target_x = (s32)div_s64_rem_sim(clamped_fp_x, MOUSEVSC_FP_SCALE, &rem_x_tmp);
        s32 target_y = (s32)div_s64_rem_sim(clamped_fp_y, MOUSEVSC_FP_SCALE, &rem_y_tmp);
        bool near_edge = target_x < 96 ||
                         target_x > (MOUSEVSC_REL_WIDTH - 96) ||
                         target_y < 96 ||
                         target_y > (MOUSEVSC_REL_HEIGHT - 96);
        bool need_resync = !dev->synced_origin ||
                           dx > 128 || dx < -128 || dy > 128 || dy < -128 ||
                           ((dx || dy) && near_edge &&
                            (now_ms >= dev->last_report_ms) &&
                            (now_ms - dev->last_report_ms) > 200U);

        if (need_resync) {
            dev->rem_fp_x = rem_x_tmp;
            dev->rem_fp_y = rem_y_tmp;
            mousevsc_emit_rel(dev, -MOUSEVSC_REL_WIDTH, -MOUSEVSC_REL_HEIGHT);
            mousevsc_emit_rel(dev, target_x, target_y);
            dev->synced_origin = true;
            dev->resync_count++;
        } else {
            mousevsc_emit_rel(dev, dx, dy);
        }
        dev->last_report_ms = now_ms;
    }
}

int titaniumos_fuzz_self_test(void) {
    /* 1. Full 0..32767 sweep must sum cleanly to exact 2048x1536 */
    struct mousevsc_sim sim;
    memset(&sim, 0, sizeof(sim));
    struct hid_field_sim fx = { .logical_minimum = 0, .logical_maximum = 32767, .flags = 0 };
    struct hid_field_sim fy = { .logical_minimum = 0, .logical_maximum = 32767, .flags = 0 };

    mousevsc_step_abs(&sim, &fx, 0, &fy, 0, 100);
    assert(sim.synced_origin);
    assert(sim.cur_x == 0 && sim.cur_y == 0);

    for (s32 step = 1; step <= 32767; step += 257) {
        mousevsc_step_abs(&sim, &fx, step, &fy, step, 100 + (u64)(step / 10));
    }
    mousevsc_step_abs(&sim, &fx, 32767, &fy, 32767, 5000);
    assert(sim.cur_x == MOUSEVSC_REL_WIDTH);
    assert(sim.cur_y == MOUSEVSC_REL_HEIGHT);

    /* 2. Zero/inverted span guard must fall back safely without div-by-zero */
    struct mousevsc_sim degenerate;
    memset(&degenerate, 0, sizeof(degenerate));
    struct hid_field_sim bad = { .logical_minimum = 100, .logical_maximum = 100, .flags = 0 };
    mousevsc_step_abs(&degenerate, &bad, 100, &bad, 100, 10);
    mousevsc_step_abs(&degenerate, &bad, 16384, &bad, 16384, 20);
    assert(degenerate.synced_origin);

    /* 3. Extreme signed coordinates must clamp cleanly without overflow/UB */
    struct mousevsc_sim extreme;
    memset(&extreme, 0, sizeof(extreme));
    struct hid_field_sim tiny = { .logical_minimum = 0, .logical_maximum = 1, .flags = 0 };
    mousevsc_step_abs(&extreme, &tiny, -2147483648, &tiny, -2147483648, 10);
    mousevsc_step_abs(&extreme, &tiny, 2147483647, &tiny, 2147483647, 20);
    assert(extreme.synced_origin);
    assert(extreme.cur_x >= 0 && extreme.cur_x <= MOUSEVSC_REL_WIDTH);
    assert(extreme.cur_y >= 0 && extreme.cur_y <= MOUSEVSC_REL_HEIGHT);
    return 0;
}

static s32 read_s32(const uint8_t **p, size_t *rem) {
    s32 v = 0;
    if (*rem >= 4) {
        memcpy(&v, *p, 4);
        *p += 4;
        *rem -= 4;
    }
    return v;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 20) return 0;
    const uint8_t *p = data;
    size_t rem = size;

    struct hid_field_sim fx = {
        .logical_minimum = read_s32(&p, &rem),
        .logical_maximum = read_s32(&p, &rem),
        .flags = 0,
    };
    struct hid_field_sim fy = {
        .logical_minimum = read_s32(&p, &rem),
        .logical_maximum = read_s32(&p, &rem),
        .flags = 0,
    };
    uint32_t hdr_flags = (uint32_t)read_s32(&p, &rem);
    fx.flags = (hdr_flags & 1U) ? 0x04U : 0U;
    fy.flags = (hdr_flags & 2U) ? 0x04U : 0U;

    struct mousevsc_sim sim;
    memset(&sim, 0, sizeof(sim));
    u64 now_ms = 0;
    while (rem >= 10) {
        s32 vx = read_s32(&p, &rem);
        s32 vy = read_s32(&p, &rem);
        uint16_t dt = 0;
        memcpy(&dt, p, 2);
        p += 2;
        rem -= 2;
        now_ms += dt;
        mousevsc_step_abs(&sim, &fx, vx, &fy, vy, now_ms);
    }
    return 0;
}
