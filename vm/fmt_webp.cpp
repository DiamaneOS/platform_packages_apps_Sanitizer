/*
 * Copyright (C) 2026 DiamaneOS
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

// WebP through the tree's libwebp (external/webp, libwebp-decode with its demuxer): lossy, lossless, alpha, and the
// first frame of an animation. libwebp allocates with malloc, which comes from the arena (arena.cpp). It starts no
// threads unless asked (use_threads stays 0). Its function tables are set up once per process, in the broker's
// warm-up, where it also checks the CPU (on arm64 only at compile time).
//
// A still image is scaled by libwebp itself, straight into an output of the thumbnail's size, so only the decoder's
// own buffers depend on the image's size. Those are checked against the arena before anything is allocated.

#include <string.h>

#include <algorithm>
#include <cmath>
#include <utility>

#include <webp/decode.h>
#include <webp/demux.h>

#include "image.h"
#include "warmup_formats.h"

namespace decoder {
namespace {

// WebP's own limit is 16383 per side. These bound the work per file: a canvas or a still image, and an animation's
// first frame, which is decoded at full size.
constexpr uint64_t kWebpMaxPixels = 64u << 20;
constexpr size_t kSlack = 2u << 20;  // the decoders' own state, the scaler and the stripe buffer

// What libwebp itself holds for a still image of w x h: a lossless image keeps every pixel as 32 bits while it
// decodes, a lossy one keeps its alpha plane whole and a few rows of macroblocks.
uint64_t decoder_bytes(uint32_t w, uint32_t h, int format, bool alpha) {
    uint64_t px = static_cast<uint64_t>(w) * h;
    uint64_t rows = static_cast<uint64_t>(w) * 64 * 4;
    return (format == 2 ? px * 4 : 0) + (alpha ? px : 0) + rows;
}

bool fits(uint64_t bytes) {
    return arena_room(bytes + kSlack);
}

// Decodes data into rgba (premultiplied, external memory), scaled to ow x oh when that differs from w x h. With a
// crop (cw > 0), only the part cx, cy, cw x ch of the image is decoded, and w x h is that part's size.
bool decode_into(const uint8_t* data, size_t size, uint32_t w, uint32_t h, uint32_t ow, uint32_t oh, uint8_t* rgba,
                 uint32_t cx = 0, uint32_t cy = 0, uint32_t cw = 0, uint32_t ch = 0,
                 uint32_t* sourceError = nullptr) {
    WebPDecoderConfig config;
    if (!WebPInitDecoderConfig(&config)) return false;
    config.options.use_threads = 0;
    if (cw != 0) {
        config.options.use_cropping = 1;
        config.options.crop_left = static_cast<int>(cx);
        config.options.crop_top = static_cast<int>(cy);
        config.options.crop_width = static_cast<int>(cw);
        config.options.crop_height = static_cast<int>(ch);
    }
    if (ow != w || oh != h) {
        config.options.use_scaling = 1;
        config.options.scaled_width = static_cast<int>(ow);
        config.options.scaled_height = static_cast<int>(oh);
    }
    config.output.colorspace = gStraightPixels ? MODE_RGBA : MODE_rgbA;
    config.output.is_external_memory = 1;
    config.output.u.RGBA.rgba = rgba;
    config.output.u.RGBA.stride = static_cast<int>(ow * 4);
    config.output.u.RGBA.size = static_cast<size_t>(ow) * oh * 4;
    bool done = false;
    if (sourceError == nullptr) {
        const VP8StatusCode status = WebPDecode(data, size, &config);
        done = status == VP8_STATUS_OK && config.output.width == static_cast<int>(ow) &&
                config.output.height == static_cast<int>(oh);
    } else {
        *sourceError = 0;
        WebPIDecoder* decoder = WebPIDecode(nullptr, 0, &config);
        if (decoder != nullptr) {
            const VP8StatusCode status = WebPIAppend(decoder, data, size);
            int rows = 0, width = 0, height = 0, stride = 0;
            const uint8_t* pixels = WebPIDecGetRGB(decoder, &rows, &width, &height, &stride);
            const bool shape = pixels == rgba && width == static_cast<int>(ow) &&
                    height == static_cast<int>(oh) && stride == static_cast<int>(ow * 4) &&
                    rows > 0 && rows <= static_cast<int>(oh);
            done = shape && (status == VP8_STATUS_OK || status == VP8_STATUS_SUSPENDED);
            if (done && status == VP8_STATUS_SUSPENDED) *sourceError = 2;
            WebPIDelete(decoder);
        }
    }
    WebPFreeDecBuffer(&config.output);
    return done;
}

bool decode_still(const uint8_t* data, size_t size, const WebPBitstreamFeatures& f, uint32_t maxW, uint32_t maxH,
                  Sink* sink) {
    uint32_t w = static_cast<uint32_t>(f.width), h = static_cast<uint32_t>(f.height), ow, oh;
    uint32_t cx = 0, cy = 0, cw = 0, ch = 0;
    if (gRegion.on && ((gRegion.left | gRegion.top) & 1) == 0) {
        // A region at an even corner, as Android's region decoder always asks libwebp for one (Skia moves an odd
        // corner up and left by a pixel): libwebp cuts it and scales it to the sampled size itself, a part rounded
        // down and the whole image to the nearest size (SkScalingCodec), so the pixels are Android's.
        RegionAsk& r = gRegion;
        if (!region_args_ok(r.left, r.top, r.width, r.height, r.sample) || r.left >= w || r.top >= h ||
            r.width > w - r.left || r.height > h - r.top) {
            return false;
        }
        if (r.left == 0 && r.top == 0 && r.width == w && r.height == h) {
            float scale = 1.0f / static_cast<float>(r.sample);
            ow = std::max<uint32_t>(1, static_cast<uint32_t>(std::floor(scale * static_cast<float>(w) + 0.5f)));
            oh = std::max<uint32_t>(1, static_cast<uint32_t>(std::floor(scale * static_cast<float>(h) + 0.5f)));
        } else {
            cx = r.left;
            cy = r.top;
            cw = r.width;
            ch = r.height;
            ow = sampled_size(cw, r.sample);
            oh = sampled_size(ch, r.sample);
            w = cw;
            h = ch;
        }
        r.fullW = static_cast<uint32_t>(f.width);
        r.fullH = static_cast<uint32_t>(f.height);
        r.mode = kRegionExact;
    } else if (gRegion.on) {
        // A region at an odd corner: libwebp decodes the part around it from the even corner below at the sample
        // size, and region_output cuts the rect from it with an area filter.
        RegionAsk& r = gRegion;
        if (!region_args_ok(r.left, r.top, r.width, r.height, r.sample) || r.left >= w || r.top >= h ||
            r.width > w - r.left || r.height > h - r.top) {
            return false;
        }
        r.mode = kRegionArea;
        cx = r.left & ~1u;
        cy = r.top & ~1u;
        cw = r.left + r.width - cx;
        ch = r.top + r.height - cy;
        ow = std::max<uint32_t>(1, region_out(cw, r.sample));
        oh = std::max<uint32_t>(1, region_out(ch, r.sample));
        r.fullW = cw;
        r.fullH = ch;
        r.left -= cx;
        r.top -= cy;
        w = cw;
        h = ch;
    } else {
        if (gStraightPixels) {
            if (maxW == 0 || maxH == 0 || maxW > w || maxH > h ||
                static_cast<uint64_t>(maxW) * maxH > kMaxPixels) return false;
            ow = maxW;
            oh = maxH;
        } else {
            fit_box(w, h, maxW, maxH, &ow, &oh);
        }
    }
    uint64_t out = static_cast<uint64_t>(ow) * oh * 4;
    // libwebp's own memory is counted for the whole image, as for a thumbnail (a lossless image is held whole).
    if (!fits(out + decoder_bytes(static_cast<uint32_t>(f.width), static_cast<uint32_t>(f.height), f.format,
                                  f.has_alpha != 0))) {
        return false;
    }
    struct Pixels {
        uint8_t* rgba = nullptr;
        Scaler scaler = {};
        ~Pixels() {
            scaler_free(&scaler);
            arena_free(rgba);
        }
    } held;
    held.rgba = static_cast<uint8_t*>(arena_calloc(out, 1));
    uint32_t sourceError = 0;
    if (held.rgba == nullptr || !decode_into(data, size, w, h, ow, oh, held.rgba, cx, cy, cw, ch, &sourceError)) {
        return false;
    }
    if (!start_output(&held.scaler, ow, oh, ow, oh, sink)) return false;
    held.scaler.premultiplied = !gStraightPixels;
    for (uint32_t y = 0; y < oh; y++) {
        if (!scaler_push(&held.scaler, held.rgba + static_cast<size_t>(ow) * 4 * y)) return false;
    }
    bool done = scaler_done(&held.scaler) && sink_flush(sink);
    if (done) gOutcome.sourceError = sourceError;
    return done;
}

// The first frame of an animation, over a transparent canvas: the frame at its offset, decoded at full size, the rest
// of the canvas transparent. Blending and disposal only matter from the second frame on.
bool decode_first_frame(const uint8_t* data, size_t size, uint32_t maxW, uint32_t maxH, Sink* sink) {
    WebPData wd = {data, size};
    WebPDemuxer* dmx = WebPDemux(&wd);
    if (dmx == nullptr) return false;
    struct Closer {
        WebPDemuxer* d;
        WebPIterator it;
        bool have;
        ~Closer() {
            if (have) WebPDemuxReleaseIterator(&it);
            WebPDemuxDelete(d);
        }
    } c = {dmx, {}, false};
    uint32_t cw = WebPDemuxGetI(dmx, WEBP_FF_CANVAS_WIDTH), ch = WebPDemuxGetI(dmx, WEBP_FF_CANVAS_HEIGHT);
    if (cw == 0 || ch == 0 || static_cast<uint64_t>(cw) * ch > kWebpMaxPixels) return false;
    if (!WebPDemuxGetFrame(dmx, 1, &c.it)) return false;
    c.have = true;
    const WebPIterator& it = c.it;
    if (it.width <= 0 || it.height <= 0 || it.x_offset < 0 || it.y_offset < 0 ||
        static_cast<uint64_t>(it.x_offset) + static_cast<uint64_t>(it.width) > cw ||
        static_cast<uint64_t>(it.y_offset) + static_cast<uint64_t>(it.height) > ch) {
        return false;
    }
    uint32_t fw = static_cast<uint32_t>(it.width), fh = static_cast<uint32_t>(it.height);
    WebPBitstreamFeatures f;
    if (WebPGetFeatures(it.fragment.bytes, it.fragment.size, &f) != VP8_STATUS_OK ||
        static_cast<uint32_t>(f.width) != fw || static_cast<uint32_t>(f.height) != fh) {
        return false;
    }
    uint64_t frame = static_cast<uint64_t>(fw) * fh * 4;
    if (static_cast<uint64_t>(fw) * fh > kWebpMaxPixels ||
        !fits(frame + static_cast<uint64_t>(cw) * 4 + decoder_bytes(fw, fh, f.format, f.has_alpha != 0))) {
        return false;
    }
    if (gStraightPixels && !gRegion.on && it.x_offset == 0 && it.y_offset == 0 && fw == cw && fh == ch) {
        return decode_still(it.fragment.bytes, it.fragment.size, f, maxW, maxH, sink);
    }
    struct Pixels {
        uint8_t* rgba = nullptr;
        uint8_t* row = nullptr;
        Scaler scaler = {};
        ~Pixels() {
            scaler_free(&scaler);
            arena_free(row);
            arena_free(rgba);
        }
    } held;
    held.rgba = static_cast<uint8_t*>(arena_alloc(frame));
    held.row = static_cast<uint8_t*>(arena_alloc(static_cast<size_t>(cw) * 4));
    if (held.rgba == nullptr || held.row == nullptr ||
        !decode_into(it.fragment.bytes, it.fragment.size, fw, fh, fw, fh, held.rgba)) return false;
    Scaler* scaler = &held.scaler;
    gRegion.mode = kRegionArea;
    if (gStraightPixels && !gRegion.on) {
        if (maxW == 0 || maxH == 0 || maxW > cw || maxH > ch ||
            static_cast<uint64_t>(maxW) * maxH > kMaxPixels ||
            !scaler_straight_webp(scaler, cw, ch, maxW, maxH, sink) ||
            !sink_header(sink, maxW, maxH)) return false;
    } else if (!start_output(scaler, cw, ch, maxW, maxH, sink)) return false;
    scaler->premultiplied = !gStraightPixels;
    uint32_t fx = static_cast<uint32_t>(it.x_offset), fy = static_cast<uint32_t>(it.y_offset);
    for (uint32_t y = 0; y < ch; y++) {
        memset(held.row, 0, static_cast<size_t>(cw) * 4);
        if (y >= fy && y < fy + fh) {
            memcpy(held.row + static_cast<size_t>(fx) * 4, held.rgba + static_cast<size_t>(y - fy) * fw * 4,
                   static_cast<size_t>(fw) * 4);
        }
        if (!scaler_push(scaler, held.row)) return false;
    }
    return scaler_done(scaler) && sink_flush(sink);
}

// The file's ICC profile (an extended file's ICCP chunk), for the colour conversion.
void webp_colour(const uint8_t* data, size_t size) {
    WebPData wd = {data, size};
    WebPDemuxer* dmx = WebPDemux(&wd);
    if (dmx == nullptr) return;
    WebPChunkIterator ci;
    if ((WebPDemuxGetI(dmx, WEBP_FF_FORMAT_FLAGS) & ICCP_FLAG) && WebPDemuxGetChunk(dmx, "ICCP", 1, &ci)) {
        color_from_icc(ci.chunk.bytes, ci.chunk.size);
        WebPDemuxReleaseChunkIterator(&ci);
    }
    WebPDemuxDelete(dmx);
}

}  // namespace

bool decode_webp(const uint8_t* data, size_t size, uint32_t maxW, uint32_t maxH, Sink* sink, bool headerOnly,
                 uint32_t* outW, uint32_t* outH) {
    WebPBitstreamFeatures f;
    if (WebPGetFeatures(data, size, &f) != VP8_STATUS_OK) return false;
    if (f.width <= 0 || f.height <= 0 || static_cast<uint64_t>(f.width) * static_cast<uint64_t>(f.height) >
                                                 kWebpMaxPixels) {
        return false;
    }
    if (headerOnly) {
        webp_colour(data, size);  // the file's own colour space, as the decode reports it
        *outW = static_cast<uint32_t>(f.width);
        *outH = static_cast<uint32_t>(f.height);
        gOutcome.animated = f.has_animation != 0;
        // As Skia's SkWebpCodec: an alpha flag or an animation makes the encoded image non-opaque.
        gOutcome.hasAlpha = f.has_alpha != 0 || f.has_animation != 0;
        return true;
    }
    webp_colour(data, size);
    return f.has_animation ? decode_first_frame(data, size, maxW, maxH, sink)
                           : decode_still(data, size, f, maxW, maxH, sink);
}

// The latest key frame at or before frame `want` (0-based), by libwebp's anim_decode IsKeyFrame: the first frame, a
// canvas-sized frame without alpha or without blending, or a frame after one disposed to background that was
// canvas-sized or itself a key frame.
static uint32_t webp_key_frame(WebPDemuxer* dmx, uint32_t want, uint64_t cw, uint64_t ch) {
    WebPIterator it;
    if (want == 0 || !WebPDemuxGetFrame(dmx, 1, &it)) return 0;
    uint32_t key = 0, i = 0;
    bool previousKey = false, previousWhole = false;
    int previousDispose = WEBP_MUX_DISPOSE_NONE;
    do {
        const bool whole = static_cast<uint64_t>(it.width) == cw && static_cast<uint64_t>(it.height) == ch;
        const bool isKey = i == 0 || ((!it.has_alpha || it.blend_method == WEBP_MUX_NO_BLEND) && whole) ||
                           (previousDispose == WEBP_MUX_DISPOSE_BACKGROUND && (previousWhole || previousKey));
        if (isKey) key = i;
        previousKey = isKey;
        previousWhole = whole;
        previousDispose = it.dispose_method;
        i++;
    } while (i <= want && WebPDemuxNextFrame(&it));
    WebPDemuxReleaseIterator(&it);
    return key;
}

static void put24(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v);
    p[1] = static_cast<uint8_t>(v >> 8);
    p[2] = static_cast<uint8_t>(v >> 16);
}

// Frames from (0-based) to last of an animated WebP as an animated WebP of their own: VP8X, ANIM and an ANMF chunk
// per frame, rebuilt from the demuxer's frame fields, the frame's own chunks copied as they are. Starting at a key
// frame, libwebp's animation decoder composes these frames as it composes them in the whole file. Arena memory, at
// most the input's size and the headers.
static uint8_t* webp_tail(WebPDemuxer* dmx, uint32_t from, uint32_t last, uint64_t cw, uint64_t ch, uint32_t loops,
                   size_t* size) {
    WebPIterator it;
    uint64_t bytes = 12 + 18 + 14;
    if (!WebPDemuxGetFrame(dmx, static_cast<int>(from + 1), &it)) return nullptr;
    for (uint32_t i = from; i <= last; i++) {
        bytes += 8 + 16 + it.fragment.size + (it.fragment.size & 1);
        if (i < last && !WebPDemuxNextFrame(&it)) {
            WebPDemuxReleaseIterator(&it);
            return nullptr;
        }
    }
    WebPDemuxReleaseIterator(&it);
    if (bytes > 0xfffffff0u || !fits(bytes)) return nullptr;
    uint8_t* out = static_cast<uint8_t*>(arena_alloc(static_cast<size_t>(bytes)));
    if (out == nullptr) return nullptr;
    uint8_t* p = out;
    auto u32 = [&](uint32_t v) {
        put24(p, v);
        p[3] = static_cast<uint8_t>(v >> 24);
        p += 4;
    };
    memcpy(p, "RIFF", 4); p += 4;
    u32(static_cast<uint32_t>(bytes - 8));
    memcpy(p, "WEBPVP8X", 8); p += 8;
    u32(10);
    *p++ = 0x02 | 0x10;  // animation, alpha
    *p++ = 0; *p++ = 0; *p++ = 0;
    put24(p, static_cast<uint32_t>(cw - 1)); p += 3;
    put24(p, static_cast<uint32_t>(ch - 1)); p += 3;
    memcpy(p, "ANIM", 4); p += 4;
    u32(6);
    u32(0);
    *p++ = static_cast<uint8_t>(loops);
    *p++ = static_cast<uint8_t>(loops >> 8);
    if (!WebPDemuxGetFrame(dmx, static_cast<int>(from + 1), &it)) {
        arena_free(out);
        return nullptr;
    }
    for (uint32_t i = from; i <= last; i++) {
        memcpy(p, "ANMF", 4); p += 4;
        u32(static_cast<uint32_t>(16 + it.fragment.size));
        put24(p, static_cast<uint32_t>(it.x_offset / 2)); p += 3;
        put24(p, static_cast<uint32_t>(it.y_offset / 2)); p += 3;
        put24(p, static_cast<uint32_t>(it.width - 1)); p += 3;
        put24(p, static_cast<uint32_t>(it.height - 1)); p += 3;
        put24(p, static_cast<uint32_t>(std::min(it.duration, 0xffffff))); p += 3;
        *p++ = static_cast<uint8_t>((it.blend_method == WEBP_MUX_NO_BLEND ? 2 : 0) |
                                    (it.dispose_method == WEBP_MUX_DISPOSE_BACKGROUND ? 1 : 0));
        memcpy(p, it.fragment.bytes, it.fragment.size);
        p += it.fragment.size;
        if (it.fragment.size & 1) *p++ = 0;
        if (i < last) WebPDemuxNextFrame(&it);
    }
    WebPDemuxReleaseIterator(&it);
    *size = static_cast<size_t>(p - out);
    return out;
}

// An animated WebP frame by frame (kOpFrames): libwebp's animation decoder composes each frame onto the canvas
// (blending, disposal) as Android's players show it, and gives its end time. A window starts at its latest key
// frame (webp_key_frame), decoded from a rebuilt animation of the frames from there to the window's end.
bool frames_webp(const uint8_t* data, size_t size, uint32_t maxW, uint32_t maxH, Sink* sink) {
    webp_colour(data, size);
    WebPData wd = {data, size};
    WebPAnimDecoderOptions opt;
    if (!WebPAnimDecoderOptionsInit(&opt)) return false;
    opt.color_mode = MODE_rgbA;
    opt.use_threads = 0;
    // Admit both canvases and the largest possible frame decoder before libwebp allocates them.
    struct Demuxed {
        WebPDemuxer* d;
        uint8_t* tail;
        ~Demuxed() { WebPDemuxDelete(d); arena_free(tail); }
    } dmx = {WebPDemux(&wd), nullptr};
    if (dmx.d == nullptr) return false;
    uint64_t cw = WebPDemuxGetI(dmx.d, WEBP_FF_CANVAS_WIDTH), ch = WebPDemuxGetI(dmx.d, WEBP_FF_CANVAS_HEIGHT);
    const uint32_t frameCount = WebPDemuxGetI(dmx.d, WEBP_FF_FRAME_COUNT);
    if (cw == 0 || ch == 0 || cw > kMaxDimension || ch > kMaxDimension || cw * ch > kWebpMaxPixels ||
        frameCount == 0 || frameCount > frames_limit() ||
        !fits(cw * ch * 8 + decoder_bytes(static_cast<uint32_t>(cw),
                                               static_cast<uint32_t>(ch), 2, true))) {
        return false;
    }
    const uint32_t key = std::min(webp_key_frame(dmx.d, frames_target(), cw, ch), frameCount - 1);
    if (key > 0) {
        // The window's end: its first frame and at most kMaxFrames after it (frames_window_count never asks more).
        const uint32_t last = static_cast<uint32_t>(std::min<uint64_t>(
                frameCount - 1, static_cast<uint64_t>(frames_target()) + kMaxFrames - 1));
        size_t tailSize = 0;
        dmx.tail = webp_tail(dmx.d, key, last, cw, ch, WebPDemuxGetI(dmx.d, WEBP_FF_LOOP_COUNT), &tailSize);
        if (dmx.tail == nullptr) return false;
        wd = {dmx.tail, tailSize};
    }
    struct Closer {
        WebPAnimDecoder* d;
        ~Closer() { WebPAnimDecoderDelete(d); }
    } dec = {WebPAnimDecoderNew(&wd, &opt)};
    if (dec.d == nullptr) return false;
    WebPAnimInfo info;
    if (!WebPAnimDecoderGetInfo(dec.d, &info) || info.canvas_width != cw || info.canvas_height != ch ||
        info.frame_count == 0) {
        return false;
    }
    if (key == 0 ? info.frame_count != frameCount : info.frame_count > frameCount - key) return false;
    uint32_t count = frameCount;
    FramesGuard storage;
    FramesOut& out = storage.out;
    if (!frames_begin(&out, static_cast<uint32_t>(cw), static_cast<uint32_t>(ch), count,
                      WebPDemuxGetI(dmx.d, WEBP_FF_LOOP_COUNT), maxW, maxH, sink)) {
        return false;
    }
    frames_seek(&out, key);
    // A damaged later frame: the frames from there stay on the last good picture (a damaged first one fails).
    int previous = 0;
    uint8_t* last = nullptr;
    bool broken = false;
    for (uint32_t i = key; i < count && frames_more(&out); i++) {
        uint8_t* canvas = nullptr;
        int timestamp = 0;
        uint64_t ms = 0;
        if (!broken && WebPAnimDecoderHasMoreFrames(dec.d) && WebPAnimDecoderGetNext(dec.d, &canvas, &timestamp)) {
            ms = timestamp > previous ? static_cast<uint64_t>(timestamp - previous) : 0;
            previous = timestamp;
            last = canvas;
        } else {
            if (last == nullptr) return false;
            broken = true;
            canvas = last;
        }
        if (!frames_put(&out, canvas, static_cast<size_t>(cw) * 4, frame_millis(ms), true)) return false;
    }
    return frames_done(&out);
}

bool warm_up_webp() {
    uint8_t out[16 * 16 * 4];
    bool ok = true;
    for (const auto& img : {std::make_pair(kWarmupWebpLossy, sizeof(kWarmupWebpLossy)),
                            std::make_pair(kWarmupWebpLossless, sizeof(kWarmupWebpLossless))}) {
        ok &= decode_into(img.first, img.second, 16, 16, 16, 16, out);
        ok &= decode_into(img.first, img.second, 16, 16, 5, 3, out);
    }
    return ok;
}

}  // namespace decoder
