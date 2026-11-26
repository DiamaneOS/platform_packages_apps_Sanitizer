/* Copyright (C) 2026 DiamaneOS */
#pragma once
#include <stdint.h>

namespace decoder {

// The exact nearest positive IEEE half for an unsigned 16-bit sample divided by 65535.
inline uint16_t half_from_unorm16(uint16_t value) {
    if (value == 0) return 0;
    uint32_t top = value;
    uint32_t bit = 0;
    while (top > 1) {
        top >>= 1;
        bit++;
    }
    if (bit < 2) {
        return static_cast<uint16_t>(((static_cast<uint32_t>(value) << 24) + 32767) / 65535);
    }
    const uint32_t scaled = static_cast<uint32_t>(value) << (26 - bit);
    const uint32_t significand = (scaled + 32767) / 65535;
    return static_cast<uint16_t>(((bit - 1) << 10) + significand - 1024);
}

inline uint16_t premultiply_unorm16(uint16_t value, uint16_t alpha) {
    return static_cast<uint16_t>((static_cast<uint32_t>(value) * alpha + 32767) / 65535);
}

inline uint16_t load_wide16(const uint8_t* source) {
    return static_cast<uint16_t>(source[0] | (static_cast<uint32_t>(source[1]) << 8));
}

inline void store_wide16(uint8_t* target, uint16_t value) {
    target[0] = static_cast<uint8_t>(value);
    target[1] = static_cast<uint8_t>(value >> 8);
}

// Input and output may alias, the alpha is captured before any component is changed.
inline void store_half_pixel(uint8_t* target, const uint8_t* source, bool premultiplied) {
    const uint16_t alpha = load_wide16(source + 6);
    for (uint32_t component = 0; component < 3; component++) {
        const uint16_t value = load_wide16(source + component * 2);
        store_wide16(target + component * 2,
                     half_from_unorm16(premultiplied ? value : premultiply_unorm16(value, alpha)));
    }
    store_wide16(target + 6, half_from_unorm16(alpha));
}

}  // namespace decoder
