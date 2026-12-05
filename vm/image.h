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

// What the worker's decoders share: the arena, the output sink, the scaler and the decoder entry points. Each
// decoder runs in the locked-down worker: memory only from the arena, no files, no threads, no system calls but read,
// write and exit.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include "proto.h"

namespace decoder {

// ---------------------------------------------------------------------------------------------------------------
// Memory (arena.cpp). In a worker every allocation, the libraries' malloc included (the link wraps malloc, calloc,
// realloc, free and the aligned forms), comes from one fixed arena with a real free list, so a decoder that frees
// and allocates again per tile or frame stays within it. In the broker (the warm-up) it is the C library's heap.
//
// The arena is mapped as large as the VM's memory (decoder_vm.cpp, arena_bytes_for), and each worker may grow into it
// only as far as the memory the VM has free when that worker starts, less a margin (worker_memory): so a worker is
// refused memory cleanly instead of being killed by the kernel. The rest is unmapped in the worker before its
// lockdown, so not even a compromised worker reaches more. A worker starts with kArenaDefault (or less, when less
// is free) and a decoder that knows from the declared size that it needs more (a large single HEVC image, a large
// progressive JPEG) asks for it with arena_allow.

constexpr size_t kArenaDefault = 64u << 20;

void arena_setup(uint8_t* base, size_t size);
// In a worker before its lockdown: unmaps the arena past memory bytes (at a page). False when that fails.
bool arena_unmap_beyond(size_t memory);
// Lets this worker use up to n bytes of the arena in all (never more than its memory). True when that much is allowed.
bool arena_allow(size_t n);
// True when another n bytes fit, asking for them when they do not fit the current allowance.
bool arena_room(size_t n);
size_t arena_limit();  // the whole arena, in a worker what it may grow to
// The worker was refused memory that the VM has (it fits the arena) but did not have free when the worker started:
// then a failure is not the file's (kBusy), and the same file is tried again later.
bool arena_short();
// The exit code of a worker whose allocation failed that way (decoder_vm.cpp: kExitBusy, or kExitBigLane in the small
// lane, whose arena is small on purpose).
void arena_short_exit(int code);
// From now on malloc and friends use the arena, which starts empty, and this worker may grow to memory bytes of it.
void arena_enter_worker(size_t memory);
bool arena_in_worker();
void* arena_alloc(size_t n);
void* arena_calloc(size_t n, size_t k);
void* arena_realloc(void* p, size_t n);
void* arena_memalign(size_t align, size_t n);
void arena_free(void* p);
size_t arena_left();  // bytes not in use (a request may still fail on fragmentation)
size_t arena_peak();  // the most the arena was ever filled to (pages touched)
#ifdef DECODER_TEST_HOOKS
uint8_t* arena_worker_end();  // test builds: the end of this worker's part of the arena, at a page
#endif

// ---------------------------------------------------------------------------------------------------------------
// Output: a stripe buffer flushed to the pipe. fd -1 discards (the warm-up and the measurements).

constexpr size_t kStripeBytes = 64u << 10;

struct Sink {
    int fd;
    uint8_t* buf;
    size_t used;
};

bool sink_flush(Sink* s);
bool sink_put(Sink* s, const uint8_t* p, size_t n);
// The worker's thumbnail header to the broker: "DSR4", width, height, gRotation (plus kMirrored when gFlip),
// gColorSpace, gGainW, gGainH. With a
// gain map, the base image's pixels are followed by the gain block (proto.h kGainBlockBytes) and its pixels.
bool sink_header(Sink* s, uint32_t w, uint32_t h);
extern uint32_t gGainW, gGainH;
extern bool gGainPass;  // decoding the gain map itself: no header of its own

// Ultra HDR (gainmap.cpp): a JPEG's gain map, its place in the file, its size and Android's Gainmap parameters
// (ratio min and max, gamma, epsilon SDR and HDR, three channels each, then the display ratios for SDR and HDR).
struct Gainmap {
    const uint8_t* data;
    size_t size;
    uint32_t w, h;
    float params[kGainParams];
};
bool jpeg_plain_header(const uint8_t* data, size_t size, bool iccValidated);
bool gainmap_find(const uint8_t* file, size_t size, Gainmap* g);
bool gainmap_params_ok(const float* params);
extern uint32_t gRotation;

// Colour (color.cpp): a decoder hands over the file's profile before its first pixel row, scaler_push converts each
// row, and the header carries the result's colour space (kColorSrgb or kColorDisplayP3).
extern uint32_t gColorSpace;
extern float gColorDescription[16];
void color_reset();                                       // sRGB, nothing converted: each worker starts here
void color_from_icc(const uint8_t* icc, size_t len);      // an ICC profile from the file (copied)
void color_from_rgb_metadata(float gamma, const float* chromaticities);
void color_from_cicp(uint32_t primaries, uint32_t transfer);  // HEIF and AVIF colr nclx values
void color_adobe_rgb();  // a raw file's preview that piex finds in Adobe RGB, unless the JPEG has its own profile
void color_apply(uint8_t* row, uint32_t w, bool premultiplied);
void color_warm_up();                                     // in the broker, before any fork
// The image is mirrored left to right before its turn (EXIF 2, 4, 5, 7, HEIF imir): scaler_push reverses each row.
extern bool gFlip;
extern bool gWidePixels;
extern bool gStraightPixels;
extern bool gPackedAvif;
void color_apply16(uint8_t* row, uint32_t w, bool premultiplied);

// ---------------------------------------------------------------------------------------------------------------
// Scaling (decoder_vm.cpp): rows in, one at a time, straight RGBA unless premultiplied is set, premultiplied RGBA out,
// fitted exactly into the box asked for.

void fit_box(uint32_t iw, uint32_t ih, uint32_t maxW, uint32_t maxH, uint32_t* ow, uint32_t* oh);

// A region request (proto.h kOpRegion) for this worker: the rect in the stored image's pixels and the sample size,
// then (region_output) the rect in the rows the decoder gives. A decoder that crops or skips rows itself (JPEG, WebP)
// sets fullW and fullH before the output and colBase and next after it. scaler_push keeps only the rect's rows and
// columns, so every decoder that outputs through start_output or region_output decodes regions at full detail.
//
// The pixels are the ones Android's region decoder gives (kRegionPoint, the default): the decoder's own scale first
// (JPEG's DCT by 2, 4 or 8, as Skia picks it for the sample size, `native`), then every step-th pixel of that from
// the middle of each step, the sizes rounded down (a whole image at the size its codec samples it to). kRegionExact:
// the decoder cut and scaled the region itself to its final size (WebP, as libwebp does it for Android).
// kRegionArea: an area filter to ceil(width / sample) x ceil(height / sample), for decoders whose own sampling is not
// Android's (HEIF, AVIF, animation frames) and a JPEG decoded at another scale than Android's.
enum RegionMode : uint32_t { kRegionPoint = 0, kRegionExact = 1, kRegionArea = 2 };

struct RegionAsk {
    bool on;
    uint32_t left, top, width, height, sample;
    uint32_t fullW, fullH;  // the image the rect is in (0: the rows' own size)
    uint32_t x0, y0, w, h;  // the rect in the rows' space: from the first pixel taken to the last
    uint32_t colBase;       // the column the decoder's rows start at
    uint32_t next;          // the index of the next row the decoder gives
    uint32_t mode;          // RegionMode
    uint32_t native;        // kRegionPoint: the factor the decoder scaled the whole image down by (1: none)
    uint32_t stepX, stepY;  // kRegionPoint: every stepX-th column and stepY-th row from x0 and y0 (0 or 1: all)
    uint32_t cropX, cropW;  // the columns a cropping decoder gives (JPEG): Android's crop, x0 to x0 + w in it
};

// Skia's sampled size of n pixels (SkCodecPriv::GetSampledDimension): rounded down, at least 1.
constexpr uint32_t sampled_size(uint32_t n, uint32_t sample) {
    return sample == 0 ? 0 : sample > n ? 1 : n / sample;
}

// The factor Skia has libjpeg scale a JPEG down by for a sample size (SkSampledCodec::accountForNativeScaling): the
// sample itself for 2, 4 and 8, else the largest of 8, 4 and 2 that divides it, else 1. Skia samples the rest.
constexpr uint32_t jpeg_native_scale(uint32_t sample) {
    return sample == 2 || sample == 4 || sample == 8 ? sample
           : sample % 8 == 0                         ? 8
           : sample % 4 == 0                         ? 4
           : sample % 2 == 0                         ? 2
                                                     : 1;
}
extern RegionAsk gRegion;

struct Scaler {
    uint32_t iw, ih, ow, oh;
    uint32_t y;  // input rows taken
    uint32_t p;  // output rows sent
    uint64_t* hrow;
    uint64_t* acc;
    uint8_t* out;
    Sink* sink;
    bool premultiplied;  // rows come premultiplied already (every colour clamped to its alpha)
    bool independent = false;  // unassociated sampled AVIF filters RGB and alpha independently
};

bool scaler_init(Scaler* s, uint32_t iw, uint32_t ih, uint32_t ow, uint32_t oh, Sink* sink);
bool scaler_straight_webp(Scaler* s, uint32_t iw, uint32_t ih, uint32_t ow, uint32_t oh, Sink* sink);
// Region requests: the scaler and header for rows of iw x ih (the stored image, or the part a decoder cropped, scaled
// by the decoder), after mapping gRegion's rect into them. False for a rect outside the image or a reply too large.
bool region_output(Scaler* s, uint32_t iw, uint32_t ih, Sink* sink, bool straightScaling = false);
// True once every row of the region has gone to the scaler: the decoder may stop.
bool region_done();
void scaler_free(Scaler* s);
bool scaler_push(Scaler* s, uint8_t* row);
bool scaler_done(const Scaler* s);

// Animations (kOpFrames): a decoder calls frames_begin once with its canvas size, frame count and loop count, then
// frames_put once per frame with the whole composed canvas as it is shown (straight RGBA unless premultiplied), which
// is left unchanged. Every frame goes out at the same size, fitted into the box and scaled down further until all
// frames fit kMaxFramesBytes. A window request (proto.h frames_window_count) sends only the window's frames, each at
// the size one frame has in any window: a decoder still composes every frame before the window (frames_put passes
// them over, frames_wanted tells a decoder that converts rows itself) and stops once frames_more is false.
struct FramesOut {
    uint32_t cw, ch, ow, oh, count, sent;  // count: the frames sent, the window's or all
    uint8_t* row;
    Sink* sink;
    uint32_t first, index;  // the window's first frame, the frames composed so far
};
struct FramesGuard {
    FramesOut out = {};
    FramesGuard() = default;
    FramesGuard(const FramesGuard&) = delete;
    FramesGuard& operator=(const FramesGuard&) = delete;
    ~FramesGuard() { arena_free(out.row); }
};
bool frames_begin(FramesOut* f, uint32_t cw, uint32_t ch, uint32_t count, uint32_t loops, uint32_t maxW,
                  uint32_t maxH, Sink* sink);
bool frames_put(FramesOut* f, const uint8_t* canvas, size_t stride, uint32_t durationMs, bool premultiplied);
bool frames_start(FramesOut* f, uint32_t durationMs, Scaler* scaler, bool premultiplied);
bool frames_finish(FramesOut* f, Scaler* scaler);
bool frames_done(FramesOut* f);  // every frame sent, the output flushed, the row freed
bool frames_wanted(const FramesOut* f);  // the next frame is sent (else frames_skip passes it over)
void frames_skip(FramesOut* f);
bool frames_more(const FramesOut* f);  // frames are left to send
void frames_seek(FramesOut* f, uint32_t frame);  // a decoder starts at this independent frame (at most the first)
uint32_t frames_limit();   // the most frames an animation may have for this request
uint32_t frames_target();  // the first frame the request sends: a decoder may start at an independent frame before it
// The encoded delay, bounded for the wire. Each public player applies its own short-delay policy.
uint32_t frame_millis(uint64_t ms);

using FramesFn = bool (*)(const uint8_t* data, size_t size, uint32_t maxW, uint32_t maxH, Sink* sink);
bool frames_gif(const uint8_t*, size_t, uint32_t, uint32_t, Sink*);   // fmt_wuffs.cpp
bool frames_webp(const uint8_t*, size_t, uint32_t, uint32_t, Sink*);  // fmt_webp.cpp
bool frames_heif(const uint8_t*, size_t, uint32_t, uint32_t, Sink*);

// Fits the image into the box, sends the header and sets up the scaler: the common start of every decoder's pixels.
bool start_output(Scaler* s, uint32_t iw, uint32_t ih, uint32_t maxW, uint32_t maxH, Sink* sink,
                  bool straightScaling = false);

// ---------------------------------------------------------------------------------------------------------------
// What a decoder reports besides success. Set by the decoder, read by the worker.

struct Outcome {
    uint32_t sourceError = 0;
    uint32_t bitDepth = 8;
    bool hasAlpha = true;
    bool plainJpegHeader = false;
    uint32_t heifTransform = 0;  // 0 when unknown, else 1 + clockwise quarter turns + 4 if mirrored first
    bool animated;     // probe: more than one frame
    bool unsupported;  // a valid file of a kind the VM does not decode (answered UNSUPPORTED, not INVALID)
    bool jpegPreview;  // a raw file decoded as its JPEG preview: reported as a JPEG, as Skia's codec for it
};
extern Outcome gOutcome;

// Every decoder: headerOnly stops after the header and reports the stored size in *w, *h (and gOutcome.animated).
// Otherwise it decodes the first frame into the sink, fitted into maxW x maxH. False for a broken or hostile file or
// a limit that was hit.
using DecodeFn = bool (*)(const uint8_t* data, size_t size, uint32_t maxW, uint32_t maxH, Sink* sink,
                          bool headerOnly, uint32_t* w, uint32_t* h);

bool decode_png(const uint8_t*, size_t, uint32_t, uint32_t, Sink*, bool, uint32_t*, uint32_t*);
bool decode_jpeg(const uint8_t*, size_t, uint32_t, uint32_t, Sink*, bool, uint32_t*, uint32_t*);
bool decode_gif(const uint8_t*, size_t, uint32_t, uint32_t, Sink*, bool, uint32_t*, uint32_t*);    // fmt_wuffs.cpp
bool decode_bmp(const uint8_t*, size_t, uint32_t, uint32_t, Sink*, bool, uint32_t*, uint32_t*);    // fmt_wuffs.cpp
bool decode_wbmp(const uint8_t*, size_t, uint32_t, uint32_t, Sink*, bool, uint32_t*, uint32_t*);   // fmt_wuffs.cpp
bool decode_webp(const uint8_t*, size_t, uint32_t, uint32_t, Sink*, bool, uint32_t*, uint32_t*);   // fmt_webp.cpp
bool decode_ico(const uint8_t*, size_t, uint32_t, uint32_t, Sink*, bool, uint32_t*, uint32_t*);    // fmt_ico.cpp
bool decode_heif(const uint8_t*, size_t, uint32_t, uint32_t, Sink*, bool, uint32_t*, uint32_t*);   // fmt_heif.cpp
bool decode_dng(const uint8_t*, size_t, uint32_t, uint32_t, Sink*, bool, uint32_t*, uint32_t*);    // fmt_dng.cpp
// Whether a raw file is shown turned as its orientation asks. Skia turns only the JPEG preview piex finds (SkRawCodec
// hands piex's orientation to its JPEG codec): a DNG the DNG SDK develops keeps its stored orientation, as SkRawCodec's
// own origin is the default (top left).
bool dng_turned(const uint8_t* data, size_t size);  // fmt_dng.cpp
// A DNG without a JPEG preview, developed by the DNG SDK as Skia's SkRawCodec does (fmt_dng_sdk.cpp, the one file of
// the program built with C++ exceptions, which the SDK throws). headerOnly: the size of the image it renders.
bool decode_dng_sdk(const uint8_t*, size_t, uint32_t, uint32_t, Sink*, bool, uint32_t*, uint32_t*);

// Warm-ups that the broker runs before it forks: libraries that check the CPU through /proc or set up their tables
// once per process do it here, never in a worker.
bool warm_up_webp();  // false when a warm-up image did not decode
bool warm_up_heif();
bool warm_up_dng();      // fmt_dng.cpp: a tiny DNG developed by the DNG SDK
bool warm_up_dng_sdk();  // fmt_dng_sdk.cpp: a first exception thrown and caught before any fork
bool xml_salt_for_worker();  // fmt_dng_sdk.cpp: the worker's own expat hash salt, read before the lockdown

}  // namespace decoder
