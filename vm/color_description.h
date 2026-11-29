/* Copyright (C) 2026 DiamaneOS */
#pragma once
#include <cmath>
#include <cstddef>
namespace decoder {
static_assert(sizeof(float) == 4, "32-bit colour scalars required");
constexpr size_t kColorDescriptionFloats = 16;
constexpr size_t kColorDescriptionBytes = kColorDescriptionFloats * sizeof(float);
// The float arithmetic of android.graphics.ColorSpace.Rgb(name, toXYZ, transfer) for a matrix to XYZ: primaries, white
// point, the matrix rebuilt from them, its inverse and the adaptation to D50 (computePrimaries, computeWhitePoint,
// computeXYZMatrix, inverse3x3, adaptToIlluminantD50). Whether every number stays finite, as it has to, else the
// constructor divides by zero (a primary on the x axis, two primaries of one X:Y ratio, a white point of no light).
// The same steps, in the same float order, as DecodeChecks.rgbMathFinite, never fused.
namespace colour_math {
inline bool finite(const float* m) {
    for (size_t i = 0; i < 9; ++i) if (!std::isfinite(m[i])) return false;
    return true;
}
inline void inverse(const float* m, float* out) {
#pragma clang fp contract(off)
    const float a = m[0], b = m[3], c = m[6], d = m[1], e = m[4], f = m[7], g = m[2], h = m[5], i = m[8];
    const float aa = e * i - f * h, bb = f * g - d * i, cc = d * h - e * g;
    const float det = a * aa + b * bb + c * cc;
    out[0] = aa / det; out[1] = bb / det; out[2] = cc / det;
    out[3] = (c * h - b * i) / det; out[4] = (a * i - c * g) / det; out[5] = (b * g - a * h) / det;
    out[6] = (b * f - c * e) / det; out[7] = (c * d - a * f) / det; out[8] = (a * e - b * d) / det;
}
inline void multiply(const float* l, const float* r, float* out) {
#pragma clang fp contract(off)
    out[0] = l[0] * r[0] + l[3] * r[1] + l[6] * r[2]; out[1] = l[1] * r[0] + l[4] * r[1] + l[7] * r[2];
    out[2] = l[2] * r[0] + l[5] * r[1] + l[8] * r[2]; out[3] = l[0] * r[3] + l[3] * r[4] + l[6] * r[5];
    out[4] = l[1] * r[3] + l[4] * r[4] + l[7] * r[5]; out[5] = l[2] * r[3] + l[5] * r[4] + l[8] * r[5];
    out[6] = l[0] * r[6] + l[3] * r[7] + l[6] * r[8]; out[7] = l[1] * r[6] + l[4] * r[7] + l[7] * r[8];
    out[8] = l[2] * r[6] + l[5] * r[7] + l[8] * r[8];
}
inline bool close(float a, float b) { return a == b || std::fabs(a - b) <= 1e-3f; }
}  // namespace colour_math

inline bool rgb_math_finite(const float* p) {
#pragma clang fp contract(off)
    using namespace colour_math;
    const float rs = p[0] + p[1] + p[2], gs = p[3] + p[4] + p[5], bs = p[6] + p[7] + p[8];
    const float w0 = p[0] + p[3] + p[6], w1 = p[1] + p[4] + p[7], w2 = p[2] + p[5] + p[8];
    const float ws = w0 + w1 + w2;
    const float wx = w0 / ws, wy = w1 / ws;
    float t[9];
    if (p[1] == 0 && p[2] == 0 && p[3] == 0 && p[5] == 0 && p[6] == 0 && p[7] == 0) {
        for (size_t i = 0; i < 9; ++i) t[i] = p[i];
    } else {
        const float rx = p[0] / rs, ry = p[1] / rs, gx = p[3] / gs, gy = p[4] / gs, bx = p[6] / bs, by = p[7] / bs;
        const float oneRxRy = (1 - rx) / ry, oneGxGy = (1 - gx) / gy, oneBxBy = (1 - bx) / by;
        const float oneWxWy = (1 - wx) / wy;
        const float rxRy = rx / ry, gxGy = gx / gy, bxBy = bx / by, wxWy = wx / wy;
        const float bY = ((oneWxWy - oneRxRy) * (gxGy - rxRy) - (wxWy - rxRy) * (oneGxGy - oneRxRy))
                / ((oneBxBy - oneRxRy) * (gxGy - rxRy) - (bxBy - rxRy) * (oneGxGy - oneRxRy));
        const float gY = (wxWy - rxRy - bY * (bxBy - rxRy)) / (gxGy - rxRy);
        const float rY = 1 - gY - bY;
        const float rYRy = rY / ry, gYGy = gY / gy, bYBy = bY / by;
        const float made[9] = {rYRy * rx, rY, rYRy * (1 - rx - ry), gYGy * gx, gY, gYGy * (1 - gx - gy),
                               bYBy * bx, bY, bYBy * (1 - bx - by)};
        for (size_t i = 0; i < 9; ++i) t[i] = made[i];
    }
    float inv[9];
    inverse(t, inv);
    if (!finite(t) || !finite(inv)) return false;
    if (close(wx, 0.34567f) && close(wy, 0.35850f)) return true;  // already D50: no adaptation
    const float bradford[9] = {0.8951f, -0.7502f, 0.0389f, 0.2664f, 1.7135f, -0.0685f, -0.1614f, 0.0367f, 1.0296f};
    const float sx = wx / wy, sz = (1 - wx - wy) / wy;
    const float dx = 0.34567f / 0.35850f, dz = (1 - 0.34567f - 0.35850f) / 0.35850f;
    float src[3], dst[3];
    for (size_t k = 0; k < 3; ++k) {
        src[k] = bradford[k] * sx + bradford[3 + k] * 1.0f + bradford[6 + k] * sz;
        dst[k] = bradford[k] * dx + bradford[3 + k] * 1.0f + bradford[6 + k] * dz;
    }
    const float ratio[3] = {dst[0] / src[0], dst[1] / src[1], dst[2] / src[2]};
    float diag[9], bradfordInverse[9], adaptation[9], adapted[9];
    for (size_t col = 0; col < 3; ++col) for (size_t row = 0; row < 3; ++row) {
        diag[col * 3 + row] = ratio[row] * bradford[col * 3 + row];
    }
    inverse(bradford, bradfordInverse);
    multiply(bradfordInverse, diag, adaptation);
    multiply(adaptation, t, adapted);
    return finite(adapted);
}

// Decoded XYZ D50 columns and a,b,c,d,e,f,g, never an encoded profile.
inline bool color_description_ok(const float* p) {
    for (size_t i = 0; i < kColorDescriptionFloats; ++i) {
        if (!std::isfinite(p[i]) || std::fabs(p[i]) > 65536.0f) return false;
    }
    const double det = static_cast<double>(p[0]) * (static_cast<double>(p[4])*p[8] - static_cast<double>(p[7])*p[5])
            - static_cast<double>(p[3]) * (static_cast<double>(p[1])*p[8] - static_cast<double>(p[7])*p[2])
            + static_cast<double>(p[6]) * (static_cast<double>(p[1])*p[5] - static_cast<double>(p[4])*p[2]);
    if (!std::isfinite(det) || std::fabs(det) < 1e-12) return false;
    for (size_t i = 0; i < 9; i += 3) {
        if (std::fabs(static_cast<double>(p[i]) + p[i+1] + p[i+2]) < 1e-12) return false;
    }
    const double a=p[9], c=p[11], d=p[12], g=p[15];
    return d >= 0 && d <= 1.00000011920928955078125 && a >= 0 && c >= 0 && g >= 0
            && !(d == 0 && (a == 0 || g == 0)) && !(d >= 1 && c == 0)
            && !((a == 0 || g == 0) && c == 0) && p[9]*p[12]+p[10] >= 0 && rgb_math_finite(p);
}
}  // namespace decoder
