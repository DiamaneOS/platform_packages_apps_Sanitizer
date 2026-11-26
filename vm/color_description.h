/* Copyright (C) 2026 DiamaneOS */
#pragma once
#include <cmath>
#include <cstddef>
namespace decoder {
static_assert(sizeof(float) == 4, "32-bit colour scalars required");
constexpr size_t kColorDescriptionFloats = 16;
constexpr size_t kColorDescriptionBytes = kColorDescriptionFloats * sizeof(float);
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
            && !((a == 0 || g == 0) && c == 0) && p[9]*p[12]+p[10] >= 0;
}
}  // namespace decoder
