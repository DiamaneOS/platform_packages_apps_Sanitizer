/* Copyright (C) 2026 DiamaneOS */
#pragma once

#include <png.h>

#include "image.h"

namespace decoder {

inline void png_color(png_structp png, png_infop info) {
    png_charp name = nullptr;
    png_bytep profile = nullptr;
    png_uint_32 length = 0;
    int compression = 0;
    if (png_get_iCCP(png, info, &name, &compression, &profile, &length) == PNG_INFO_iCCP) {
        color_from_icc(profile, length);
        return;
    }
    if (png_get_valid(png, info, PNG_INFO_sRGB)) return;

    png_fixed_point fixed[8];
    float chromaticities[8];
    const float* primaries = nullptr;
    if (png_get_cHRM_fixed(png, info, &fixed[0], &fixed[1], &fixed[2], &fixed[3],
                          &fixed[4], &fixed[5], &fixed[6], &fixed[7]) == PNG_INFO_cHRM) {
        for (size_t i = 0; i < 8; ++i) chromaticities[i] = static_cast<float>(fixed[i]) * 0.00001f;
        primaries = chromaticities;
    }
    png_fixed_point fixedGamma = 0;
    const float gamma = png_get_gAMA_fixed(png, info, &fixedGamma) == PNG_INFO_gAMA
            ? 1.0f / (static_cast<float>(fixedGamma) * 0.00001f) : 0.0f;
    color_from_rgb_metadata(gamma, primaries);
}

}  // namespace decoder
