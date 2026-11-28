// Copyright (C) 2026 DiamaneOS
struct AvifPackedPlanes {
    uint16_t *memory = nullptr, *input[4] = {}, *scaled[4] = {}, *temporary = nullptr;
    uint32_t width = 0, height = 0, bandH = 0, cw = 0, sw = 0, sh = 0, scw = 0;
    bool alpha = false;
    Crop crop = {};
    ~AvifPackedPlanes() { arena_free(memory); }
    bool init(uint32_t w, uint32_t h, uint32_t tileW, uint32_t tileH, Crop cr, bool hasAlpha) {
        width = w; height = h; cw = (w + 1) / 2; crop = cr; alpha = hasAlpha;
        sw = std::max(1u, (cr.w + gRegion.sample / 2) / gRegion.sample);
        sh = std::max(1u, (cr.h + gRegion.sample / 2) / gRegion.sample);
        scw = (sw + 1) / 2;
        // An integral vertical scale with aligned chroma rows has the same box filter in every tile row.
        const uint32_t alignment = 2 * gRegion.sample;
        bandH = cr.h == h && h % alignment == 0 && tileH % alignment == 0 ? std::min(h, tileH) : h;
        const uint32_t ch = (bandH + 1) / 2, sch = (sh + 1) / 2;
        uint64_t tileWords = ((tileW + 1) / 2) * ((tileH + 1) / 2);
        uint64_t source = uint64_t(w) * bandH, target = uint64_t(sw) * sh;
        uint64_t words = (source + target) * (hasAlpha ? 2 : 1) + 2 * (uint64_t(cw) * ch + uint64_t(scw) * sch) + tileWords;
        if (words > SIZE_MAX / 2 || !arena_room(words * 2)) return false;
        memory = static_cast<uint16_t*>(arena_alloc(words * 2));
        if (!memory) return false;
        input[0] = memory; input[1] = input[0] + source; input[2] = input[1] + cw * ch;
        input[3] = input[2] + cw * ch; scaled[0] = input[3] + (hasAlpha ? source : 0);
        scaled[1] = scaled[0] + target; scaled[2] = scaled[1] + scw * sch;
        scaled[3] = scaled[2] + scw * sch; temporary = scaled[3] + (hasAlpha ? target : 0);
        return true;
    }
    bool append(const Pic& picture, const Pic* mask, uint32_t left, uint32_t top) {
        if (left >= width || top >= height || picture.shift != 2 || (mask && mask->shift != 2) || (left & 1) || (top & 1)) return false;
        uint32_t w = std::min(picture.w, width - left), h = std::min(picture.h, height - top);
        const uint32_t localTop = top % bandH;
        libyuv::CopyPlane_16(reinterpret_cast<const uint16_t*>(picture.plane[0]), picture.stride[0] / 2,
                input[0] + localTop * width + left, width, w, h);
        if (mask) libyuv::ConvertToMSBPlane_16(reinterpret_cast<const uint16_t*>(mask->plane[0]), mask->stride[0] / 2,
                input[3] + localTop * width + left, width, w, h, 10);
        uint32_t pcw = (picture.w + 1) / 2, pch = (picture.h + 1) / 2;
        for (int plane = 1; plane < 3; plane++) {
            if (picture.mono) std::fill_n(temporary, pcw * pch, uint16_t(512));
            else if (libyuv::ScalePlane_12(reinterpret_cast<const uint16_t*>(picture.plane[plane]), picture.stride[plane] / 2,
                    (picture.w + (1u << picture.ssx) - 1) >> picture.ssx,
                    (picture.h + (1u << picture.ssy) - 1) >> picture.ssy,
                    temporary, pcw, pcw, pch, libyuv::kFilterBilinear)) return false;
            libyuv::CopyPlane_16(temporary, pcw, input[plane] + localTop / 2 * cw + left / 2, cw, (w + 1) / 2, (h + 1) / 2);
        }
        if (left + w != width || (bandH == height && top + h != height)) return true;
        const Crop view = bandH == height ? crop : Crop{crop.x, 0, crop.w, h};
        const uint32_t destTop = (top - localTop) / gRegion.sample, destHeight = bandH == height ? sh : h / gRegion.sample;
        // CrabbyAvif's even-stride P010 copy leaves the last V zero when its view has odd width.
        if ((crop.w != sw || crop.h != sh) && (view.w & 1)) {
            for (uint32_t y = 0; y < (view.h + 1) / 2; y++)
                input[2][(view.y / 2 + y) * cw + (view.x + view.w - 1) / 2] = 0;
        }
        uint32_t y = view.y * width + view.x, uv = view.y / 2 * cw + view.x / 2, dst = destTop * sw, dstUv = destTop / 2 * scw;
        if (sw == crop.w && sh == crop.h) {
            if (libyuv::I010ToP010(input[0] + y, width, input[1] + uv, cw, input[2] + uv, cw,
                    scaled[0] + dst, sw, scaled[1] + 2 * dstUv, 2 * scw, view.w, view.h)) return false;
        } else if (libyuv::I420Scale_12(input[0] + y, width, input[1] + uv, cw, input[2] + uv, cw, view.w, view.h,
                scaled[0] + dst, sw, scaled[1] + dstUv, scw, scaled[2] + dstUv, scw, sw, destHeight, libyuv::kFilterBox)) return false;
        return !alpha || !libyuv::ScalePlane_16(input[3] + y, width, view.w, view.h, scaled[3] + dst, sw, sw, destHeight, libyuv::kFilterBox);
    }
    bool emit(Sink* sink, uint8_t* row, uint32_t outW, uint32_t outH, const Nclx& n) {
        const libyuv::YuvConstants* matrix = n.matrix == 1 ? (n.full ? &libyuv::kYuvF709Constants : &libyuv::kYuvH709Constants)
                : n.matrix == 9 || n.matrix == 10 ? (n.full ? &libyuv::kYuvV2020Constants : &libyuv::kYuv2020Constants)
                : (n.full ? &libyuv::kYuvJPEGConstants : &libyuv::kYuvI601Constants);
        const bool resize = crop.w != sw || crop.h != sh;
        uint32_t x0 = gRegion.left / gRegion.sample, y0 = gRegion.top / gRegion.sample;
        if (gRegion.left % gRegion.sample || gRegion.top % gRegion.sample || x0 + outW > sw || y0 + outH > sh) return false;
        for (uint32_t y = 0; y < outH; y++) {
            auto* packed = reinterpret_cast<uint32_t*>(row + sw * 4);
            const uint16_t* luma = scaled[0] + (y0 + y) * sw;
            const uint32_t uv = (y0 + y) / 2 * scw;
            auto* output = reinterpret_cast<uint8_t*>(packed);
            // Stock keeps P010 when no resize was requested and uses planar I010 after resizing.
            const int status = resize
                    ? libyuv::I010ToAR30Matrix(luma, sw, scaled[1] + uv, scw, scaled[2] + uv, scw, output, sw * 4, matrix, sw, 1)
                    : libyuv::P010ToAR30Matrix(luma, sw, scaled[1] + 2 * uv, 2 * scw, output, sw * 4, matrix, sw, 1);
            if (status) return false;
            for (uint32_t x = 0; x < outW; x++) {
                uint32_t pixel = packed[x0 + x];
                for (int channel = 0; channel < 3; channel++) store_wide16(row + x * 8 + channel * 2,
                        ((((pixel >> ((2 - channel) * 10)) & 1023) * 65535u) + 511) / 1023);
                // Stock uses the resized image depth when importing alpha.
                uint32_t a = alpha ? (scaled[3][(y0 + y) * sw + x0 + x] >> (resize ? 8 : 14)) & 3 : 3;
                store_wide16(row + x * 8 + 6, a * 21845u);
            }
            color_apply16(row, outW, false);
            for (uint32_t x = 0; x < outW; x++) store_half_pixel(row + x * 8, row + x * 8, true);
            if (!sink_put(sink, row, outW * 8)) return false;
        }
        return sink_flush(sink);
    }
};
