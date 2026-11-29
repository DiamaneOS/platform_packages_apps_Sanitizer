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

// The wire protocol between the decode service on Android and the broker in the protected VM, over one vsock stream.
// Little endian, fixed headers, one request and one reply at a time. Android parses only these headers and the pixels
// (whose length the header fixes). GuestLink.java mirrors every constant here.
//
//   request:  Request header, then inputLen bytes of the file.
//   reply:    Reply header, then payloadLen bytes, then an End trailer. A worker that fails after the header was
//             sent: the broker keeps the promised length with zeros and the trailer carries the verdict (INVALID,
//             INTERNAL, BUSY or, in the small lane, BIG_LANE). A trailer after pixels is never UNSUPPORTED.

#pragma once

#include <stdint.h>

#include <algorithm>

namespace decoder {

constexpr uint32_t kPort = 5685;       // the big lane: any file
constexpr uint32_t kSmallPort = 5686;  // the small lane, beside it: small files only (kSmallInputBytes, kSmallPixels)

constexpr uint32_t kRequestMagic = 0x31305144;  // "DQ01"
constexpr uint32_t kReplyMagic = 0x31305344;    // "DS01"
constexpr uint32_t kEndMagic = 0x31304544;      // "DE01"

enum Op : uint32_t {
    kOpPing = 1,       // no input, reply payload 0
    kOpProbe = 2,      // format, size, animation (GIF, WebP, PNG, HEIF and AVIF only), no pixels
    kOpThumbnail = 3,  // pixels fitting arg0 x arg1, payload width * height * 4 premultiplied RGBA
    kOpHook = 5,       // test builds only: arg0 selects a lockdown hook
    kOpFrames = 6,     // an animation: every frame fitting arg0 x arg1, or a window of them, see kMaxFrames
    kOpRegion = 7,     // a region of the stored image at full detail, see region_args_ok
    kOpGainmap = 8,    // only gain pixels, arg0/arg1 are the requested stored-base dimensions
    kOpGainRegion = 9, // a region of the gain image at full detail, see kGainMono
    kOpJpegRows = 10,  // every row of a large plain JPEG once, see pixel_request_ok
};

enum Status : int32_t {
    kOk = 0,
    kUnsupported = 2,  // not a format the VM decodes, or a kind of it the VM does not decode (a 10-bit HEIF)
    kInvalid = 3,      // broken or hostile file, or a limit was hit
    kInternal = 4,     // the worker died (seccomp's kill, a crash, the CPU limit) or the broker failed (no pipe, no fork)
    kBusy = 5,         // the worker was stopped for a reason outside the file: the VM ran out of memory, or the worker
                       // got too little CPU before the wall deadline. Never a verdict on the file: try again later.
    kIncomplete = 7,
    kMalformed = 8,
    kBigLane = 6,      // small lane only: the file is too large for it (input, declared pixels or memory). Never a
                       // verdict: send it again on the big lane.
};

// The small lane runs beside the big one (a second broker with its own zygote, on kSmallPort), so icons and small
// thumbnails do not wait behind a large decode. It takes files of at most kSmallInputBytes whose header declares at
// most kSmallPixels, decoded in a worker of at most kSmallArena (decoder_vm.cpp). Anything else, and any file that
// needs more memory than that, is answered kBigLane, decided in the VM from the file itself, never from the request.
constexpr uint32_t kSmallInputBytes = 1u << 20;
constexpr uint32_t kSmallPixels = 1u << 20;

// The contract's FORMAT_* values (IDecodeService.aidl).
enum Format : uint32_t {
    kFormatUnknown = 0,
    kFormatJpeg = 1,
    kFormatPng = 2,
    kFormatGif = 3,
    kFormatWebp = 4,
    kFormatBmp = 5,
    kFormatHeif = 6,
    kFormatAvif = 7,
    kFormatDng = 8,
    kFormatIco = 9,
    kFormatWbmp = 10,
};

// Large JPEG and PNG pixel operations stream. Other operations use one memory file admitted against available RAM.
// Both paths keep the existing wire ceiling. kMaxBufferedBytes is the threshold for the streaming choice.
constexpr uint32_t kMaxInputBytes = 256u << 20;
constexpr uint32_t kMaxBufferedBytes = 32u << 20;
constexpr uint32_t kMaxDimension = 65535;
constexpr uint32_t kMaxPixels = 8u << 20;
constexpr uint64_t kMaxRowsPixels = 100u << 20;  // kOpJpegRows: more than any caller can hold (DecodeMemory)

// An animation's frames (kOpFrames): Reply.width x height is every frame's size, Reply.extra the number of frames, at
// most kMaxFrames, and the payload is the loop count (4 bytes, 0: forever), then per frame its duration in
// milliseconds (4 bytes, at most kMaxFrameMillis) and its premultiplied RGBA pixels, each frame composed onto the whole
// canvas as it is shown. The payload is at most kMaxFramesBytes: the worker scales the frames down until they fit.
constexpr uint32_t kMaxFrameMillis = 0xffffff;
constexpr uint32_t kMaxFramesBytes = 32u << 20;
// Software frame objects have a separate bounded client allowance.
constexpr uint32_t kFrameObjectBytes = 4096;
constexpr uint32_t kMaxFrameObjectBytes = 32u << 20;
constexpr uint32_t kMaxFrames = kMaxFrameObjectBytes / kFrameObjectBytes;

// A window of frames (kOpFrames with arg3 >= 1): the frames from arg2 on, as many as frames_window_count gives, all at
// the size one frame has in any window (the box, shrunk only when one frame would not fit kMaxFramesBytes). The
// payload is the colour description (custom only), the loop count, the first frame (arg2 echoed), the total frame
// count, then per frame its duration and pixels. Reply.extra is the window's frame count. arg3 0 asks every frame.
constexpr uint32_t kFramesWindowHeader = 12;
// A window's animation may have up to kMaxTimelineFrames frames (every-frame replies keep kMaxFrames): Android keeps
// 4 bytes of duration a frame for the whole timeline.
constexpr uint32_t kMaxTimelineFrames = 1u << 20;
// A frame band (arg3 1, arg4 the band's top row + 1): the frame at exactly min(box, canvas) per side, without the
// kMaxPixels cap, and only its rows from the top on, at most frames_band_rows of them: a band, its headers, a
// duration and a colour description (64 bytes) fit kMaxFramesBytes. The window header then also holds the frame's
// height (kFramesBandHeader), Reply.height is the band's.
constexpr uint32_t kFramesBandHeader = 16;

constexpr uint32_t frames_band_rows(uint32_t width) {
    return width == 0 ? 0 : std::max<uint32_t>(1, (kMaxFramesBytes - kFramesBandHeader - 4 - 64) / 4 / width);
}

constexpr uint32_t frames_window_count(uint32_t first, uint32_t window, uint32_t total, uint64_t frameBytes,
                                       uint32_t descriptionBytes) {
    return first >= total || window == 0 || descriptionBytes + kFramesWindowHeader + 4 + frameBytes > kMaxFramesBytes
           ? 0
           : static_cast<uint32_t>(std::min<uint64_t>(
                     std::min<uint64_t>(window, total - first),
                     (kMaxFramesBytes - descriptionBytes - kFramesWindowHeader) / (4 + frameBytes)));
}

struct Request {
    uint32_t magic;
    uint32_t op;
    uint32_t arg0;  // thumbnail: max width, hook: hook number, region: left
    uint32_t arg1;  // thumbnail: max height, region: top
    uint32_t inputLen;
    uint32_t arg2;  // thumbnail: pixel format, region: width
    uint32_t arg3;  // region: height, thumbnail: 1 for an explicit RGBA JPEG gain preview up to 64 x 64
    uint32_t arg4;  // region: low16 bits sample size, upper bits pixel format
};
static_assert(sizeof(Request) == 32);

// A region (kOpRegion): left arg0, top arg1, width arg2, height arg3 in the stored image's pixels (never turned or
// mirrored, as Android's region decoder reads it), and a sample size arg4 of 1 to kMaxRegionSample. The reply is a
// thumbnail with rotation 0 and no gain map: the region at full detail, sampled as Android's region decoder samples
// it for JPEG, PNG and (at an even corner) WebP, the same size and pixels, else scaled down by an area filter. Never
// more than region_out(width, sample) x region_out(height, sample), which is at most kMaxPixels. A region outside the
// image is INVALID.
constexpr uint32_t kMaxRegionSample = 64;

// In a thumbnail's Reply.extra (and the worker's header) with the rotation: the pixels were mirrored left to right
// before the turn (EXIF orientations 2, 4, 5 and 7, HEIF imir). A region never is.
constexpr uint32_t kMirrored = 1u << 16;

constexpr uint32_t region_out(uint32_t n, uint32_t sample) {
    return sample == 0 ? 0 : static_cast<uint32_t>((static_cast<uint64_t>(n) + sample - 1) / sample);
}

constexpr bool region_args_ok(uint32_t left, uint32_t top, uint32_t width, uint32_t height, uint32_t sample) {
    return width >= 1 && height >= 1 && sample >= 1 && sample <= kMaxRegionSample && left < kMaxDimension &&
           top < kMaxDimension && width <= kMaxDimension - left && height <= kMaxDimension - top &&
           static_cast<uint64_t>(region_out(width, sample)) * region_out(height, sample) <= kMaxPixels;
}

// A gain region (kOpGainRegion): the region arguments of kOpRegion over the gain image of an Ultra HDR JPEG held whole,
// in the gain image's stored pixels, pixel format 0. The region is clipped to the gain image (no overlap is INVALID), so
// a one-row and a one-column region from 0, 0 give its stored size. The reply is a region's: never turned, no gain
// block, sRGB, every alpha 255. Replies to kOpGainmap and kOpGainRegion carry kGainMono in Reply.extra when the gain
// image is greyscale: Android decodes such a gain map to Gray_8 and hands it out as ALPHA_8, R = G = B here.
constexpr uint32_t kGainMono = 1u << 17;

constexpr uint32_t kWidePixels = 0x100;
constexpr uint32_t kStraightPixels = 0x200;
constexpr uint32_t kRegionSampleMask = 0xffff;
constexpr uint32_t kProbeDepthShift = 8;
constexpr uint32_t kProbeAlpha = 1u << 16;
constexpr uint32_t kProbeMetadata = 1u << 17;
constexpr uint32_t kProbePlainJpegHeader = 1u << 18;
constexpr uint32_t kProbeHeifTransformShift = 19;
constexpr uint32_t kProbeHeifTransformMask = 15u << kProbeHeifTransformShift;

constexpr uint32_t request_pixel_format(const Request& request) {
    const uint32_t format = request.op == kOpThumbnail ? request.arg2
           : request.op == kOpRegion || request.op == kOpGainRegion ? request.arg4 >> 16 : 0;
    return request.op == kOpRegion && format == 7 ? 3 : format;
}

constexpr uint32_t request_sample(const Request& request) {
    return request.arg4 & kRegionSampleMask;
}

constexpr bool pixel_request_ok(const Request& request) {
    return request_pixel_format(request) <= 3 &&
           ((request_pixel_format(request) & 2) == 0 || request.op == kOpRegion
             || (request.op == kOpThumbnail && request_pixel_format(request) == 2)) &&
           (request.op != kOpThumbnail || (request.arg4 == 0 && (request.arg3 == 0 ||
                (request.arg3 == 1 && request.arg2 == 0 && request.arg0 >= 1 && request.arg0 <= 64 &&
                 request.arg1 >= 1 && request.arg1 <= 64)))) &&
           (request.op != kOpGainmap || (request.arg2 == 0 && request.arg3 == 0 && request.arg4 == 0)) &&
           (request.op != kOpGainRegion || request_pixel_format(request) == 0) &&
           // JPEG rows: the stored size arg0 x arg1 of a baseline 8-bit JPEG with only JFIF and ICC metadata, its rows
           // from arg2 on as opaque RGBA in order, else UNSUPPORTED before any pixel. At most kMaxRowsPixels pixels, so
           // the payload with a colour description in front fits a signed 32-bit length and a worker's zero tail stays
           // short to drain.
           (request.op != kOpJpegRows || (request.arg2 < request.arg1 && request.arg3 == 0 && request.arg4 == 0 &&
                request.arg0 >= 1 && request.arg1 >= 1 && request.arg0 <= kMaxDimension && request.arg1 <= kMaxDimension &&
                static_cast<uint64_t>(request.arg0) * request.arg1 <= kMaxRowsPixels)) &&
           (request.op != kOpFrames || (request.arg2 < kMaxTimelineFrames && request.arg3 <= kMaxFrames &&
                                        (request.arg3 != 0 || (request.arg2 == 0 && request.arg4 == 0)) &&
                                        (request.arg4 == 0 || (request.arg3 == 1 && request.arg4 <= kMaxDimension))));
}

// JPEG rows near the 32-bit payload limit, at the pixel cap and at resumed rows.
static_assert(pixel_request_ok({0, kOpJpegRows, 8160, 6144, 0, 0, 0, 0}), "rows request that fits");
static_assert(pixel_request_ok({0, kOpJpegRows, 8160, 6144, 0, 8, 0, 0}), "resumed rows request");
static_assert(pixel_request_ok({0, kOpJpegRows, 8160, 6144, 0, 6143, 0, 0}), "resumed rows at the last row");
static_assert(!pixel_request_ok({0, kOpJpegRows, 8160, 6144, 0, 6144, 0, 0}), "resumed rows past the last row");
static_assert(pixel_request_ok({0, kOpJpegRows, 10240, 10240, 0, 0, 0, 0}), "rows request at the cap");
static_assert(!pixel_request_ok({0, kOpJpegRows, 10240, 10241, 0, 0, 0, 0}), "rows request past the cap");
static_assert(!pixel_request_ok({0, kOpJpegRows, 9616, 55831, 0, 0, 0, 0}), "rows payload beyond 32 bits");
static_assert(!pixel_request_ok({0, kOpJpegRows, 23015, 23327, 0, 0, 0, 0}), "rows payload beyond 32 bits");

constexpr bool bit_depth_ok(uint32_t depth) {
    return depth == 1 || depth == 2 || depth == 4 || depth == 8 || depth == 10 || depth == 12 || depth == 16;
}

constexpr bool probe_metadata_ok(uint32_t extra, uint32_t format) {
    const uint32_t transform = (extra & kProbeHeifTransformMask) >> kProbeHeifTransformShift;
    return extra <= 1 ||
           ((extra & ~(1u | (31u << kProbeDepthShift) | kProbeAlpha | kProbeMetadata | kProbePlainJpegHeader
                       | kProbeHeifTransformMask)) == 0 &&
            (transform == 0 || (format == kFormatHeif && transform <= 8)) &&
            (extra & kProbeMetadata) != 0 && bit_depth_ok((extra >> kProbeDepthShift) & 31));
}

struct Reply {
    uint32_t magic;
    int32_t status;
    uint32_t format;
    uint32_t width;
    uint32_t height;
    uint32_t extra;  // probe: 1 when animated, thumbnail: rotation in degrees, plus kMirrored
    uint32_t payloadLen;
    uint32_t colorSpace;  // successful image replies: named colour tag and kWidePixels, 0 otherwise
};
static_assert(sizeof(Reply) == 32);

// Named source RGB profiles keep their encoded pixels. Other readable profiles are converted to one of the
// bounded output spaces in color.cpp. Android receives only these tags, never compressed ICC bytes.
enum ColorSpace : uint32_t {
    kColorSrgb = 0,
    kColorDisplayP3 = 1,
    kColorAdobeRgb = 2,
    kColorProPhotoRgb = 3,
    kColorBt2020 = 4,
    kColorBt2020Hlg = 5,
    kColorBt2020Pq = 6,
    kColorLinearSrgb = 7,
    kColorCustom = 8,
};

constexpr bool color_space_ok(uint32_t value) {
    return value <= kColorCustom;
}

// Ultra HDR: a thumbnail of a JPEG with a gain map carries it after the base pixels: the gain block ("DSG1", width,
// height, kGainParams floats as Android's Gainmap takes them: ratio min and max, gamma, epsilon SDR and HDR, three
// channels each, then the display ratios for SDR and HDR), then width * height * 4 bytes of RGBA, alpha always 255.
// The gain map is at most the base image's size and at most kMaxGainPixels. Reply.payloadLen covers both.
constexpr int kGainParams = 17;
constexpr uint32_t kGainBlockBytes = 12 + kGainParams * 4;
// The worker scales a larger gain map down to this. Base and gain map then fit one caller's share of the service's
// memory on Android (Decoder.MAX_LANE_BYTES): at most kMaxPixels * 4 + kGainBlockBytes + kMaxGainPixels * 4 bytes.
constexpr uint32_t kMaxGainPixels = 2u << 20;

struct End {
    uint32_t magic;
    int32_t status;  // 0: the worker ended cleanly
};
static_assert(sizeof(End) == 8);

// Text fields are NUL-padded.
constexpr uint32_t kTextChars = 256;   // printable ASCII
constexpr uint32_t kNumberChars = 32;  // 0-9 . / space
constexpr uint32_t kIdChars = 128;     // A-Z a-z 0-9 : . - _

enum MetaFlags : uint32_t {
    kHasOrientation = 1u << 0,
    kHasDate = 1u << 1,
    kOffsetKnown = 1u << 2,
    kHasGps = 1u << 3,
};

enum SpecialFormat : uint32_t {
    kSpecialNone = 0,
    kSpecialGif = 1,
    kSpecialMotionPhoto = 2,
    kSpecialAnimatedWebp = 3,
};

struct Meta {
    uint32_t magic;
    uint32_t version;  // 1
    uint32_t flags;    // MetaFlags
    uint32_t format;
    uint32_t width;
    uint32_t height;
    int32_t orientation;  // 0, 90, 180, 270, or -1
    uint32_t specialFormat;
    int64_t dateTakenMillis;  // UTC with kOffsetKnown, else the wall time read as UTC
    int32_t latitudeE7;       // degrees * 1e7
    int32_t longitudeE7;
    char description[kTextChars];
    char exposureTime[kNumberChars];
    char fNumber[kNumberChars];
    char iso[kNumberChars];
    char sceneCaptureType[kNumberChars];
    char documentId[kIdChars];
    char instanceId[kIdChars];
    char originalDocumentId[kIdChars];
    uint8_t reserved[208];
};
static_assert(sizeof(Meta) == 1024);

}  // namespace decoder
