/* Copyright (C) 2026 DiamaneOS */
#pragma once

#include "image.h"

namespace decoder {

// Decoding only gain pixels: no gain block of their own, a damaged gain image fails, a greyscale one is marked.
struct GainPixelsMode {
    GainPixelsMode() { gGainPass = gGainPixels = true; gGainMono = false; }
    ~GainPixelsMode() { gGainPass = gGainPixels = false; }
};

bool decode_gain_pixels(const uint8_t* data, size_t size, uint32_t targetWidth,
                        uint32_t targetHeight, uint32_t baseWidth, uint32_t baseHeight, Sink* sink) {
    Gainmap gain = {};
    if (baseWidth == 0 || baseHeight == 0 || !gainmap_find(data, size, &gain)
            || gain.w > baseWidth || gain.h > baseHeight || !gain_ready(gain, arena_left())) return false;
    const uint32_t width = std::max<uint32_t>(1, static_cast<uint32_t>(
            static_cast<double>(gain.w) * targetWidth / baseWidth + 0.5));
    const uint32_t height = std::max<uint32_t>(1, static_cast<uint32_t>(
            static_cast<double>(gain.h) * targetHeight / baseHeight + 0.5));
    color_reset();
    gRotation = 0;
    gFlip = false;
    gGainW = gGainH = 0;
    GainPixelsMode mode;
    uint32_t ignoredWidth = 0, ignoredHeight = 0;
    return decode_jpeg(gain.data, gain.size, width, height, sink, false,
                       &ignoredWidth, &ignoredHeight);
}

// kOpGainRegion: the region of the gain image at full detail, sampled as a base region is, clipped to the gain image.
bool decode_gain_region(const uint8_t* data, size_t size, uint32_t left, uint32_t top, uint32_t width,
                        uint32_t height, uint32_t sample, uint32_t baseWidth, uint32_t baseHeight, Sink* sink) {
    Gainmap gain = {};
    if (baseWidth == 0 || baseHeight == 0 || !region_args_ok(left, top, width, height, sample)
            || !gainmap_find(data, size, &gain) || gain.w > baseWidth || gain.h > baseHeight
            || left >= gain.w || top >= gain.h || !gain_ready(gain, arena_left())) return false;
    color_reset();
    gRotation = 0;
    gFlip = false;
    gGainW = gGainH = 0;
    gRegion = {true, left, top, std::min(width, gain.w - left), std::min(height, gain.h - top), sample,
               0, 0, 0, 0, 0, 0, 0, 0};
    GainPixelsMode mode;
    uint32_t ignoredWidth = 0, ignoredHeight = 0;
    return decode_jpeg(gain.data, gain.size, kMaxDimension, kMaxDimension, sink, false,
                       &ignoredWidth, &ignoredHeight);
}

}  // namespace decoder
