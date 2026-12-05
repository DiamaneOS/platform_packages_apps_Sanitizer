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

// Raw camera files as Android's SkRawCodec decodes them. piex (external/piex, the preview extractor Skia uses) looks
// at every raw format it knows (DNG, and the TIFF-based and Fujifilm formats of the camera makers): when it finds a
// JPEG preview, that preview is the image, its size and pixels, as Skia hands it to its JPEG codec. A DNG without one
// is developed by the DNG SDK (fmt_dng_sdk.cpp), as Skia's SkDngImage does. A file piex finds broken is INVALID,
// anything else UNSUPPORTED. piex allocates through operator new, which comes from the arena (arena.cpp).

#include <stdlib.h>
#include <string.h>

#include "image.h"
#include "src/piex.h"
#include "warmup_formats.h"

namespace decoder {
namespace {

class Stream : public piex::StreamInterface {
  public:
    Stream(const uint8_t* data, size_t size) : mData(data), mSize(size) {}
    piex::Error GetData(const size_t offset, const size_t length, uint8_t* data) override {
        if (offset > mSize || length > mSize - offset) return piex::kFail;
        memcpy(data, mData + offset, length);
        return piex::kOk;
    }

  private:
    const uint8_t* mData;
    size_t mSize;
};

// SkDngImage::IsTiffHeaderValid: a TIFF byte order mark and 42.
bool tiff_header(const uint8_t* data, size_t size) {
    if (size < 4) return false;
    if (data[0] == 'I' && data[1] == 'I') return data[2] == 0x2a && data[3] == 0;
    if (data[0] == 'M' && data[1] == 'M') return data[2] == 0 && data[3] == 0x2a;
    return false;
}

// The JPEG preview piex finds in a raw file, as SkRawCodec looks for it: 1 when there is one (in *preview), 0 when there
// is none, -1 for a raw file piex finds broken.
int find_jpeg_preview(Stream* stream, piex::PreviewImageData* preview) {
    if (!piex::IsRaw(stream)) return 0;
    piex::Error err = piex::GetPreviewImageData(stream, preview);
    if (err == piex::kFail) return -1;
    const piex::Image& img = preview->preview;
    return err == piex::kOk && img.length > 0 && img.format == piex::Image::kJpegCompressed ? 1 : 0;
}

}  // namespace

bool decode_dng(const uint8_t* data, size_t size, uint32_t maxW, uint32_t maxH, Sink* sink, bool headerOnly,
                uint32_t* outW, uint32_t* outH) {
    Stream stream(data, size);
    piex::PreviewImageData preview;
    const int found = find_jpeg_preview(&stream, &preview);
    if (found < 0) return false;  // a raw file piex finds broken: INVALID, as Skia
    if (found > 0) {
        const piex::Image& img = preview.preview;
        if (img.offset > size || img.length > size - img.offset) return false;
        // The largest JPEG preview is the image: its own size, never the sensor's.
        gOutcome.jpegPreview = true;
        if (preview.color_space == piex::PreviewImageData::kAdobeRgb) color_adobe_rgb();
        return decode_jpeg(data + img.offset, img.length, maxW, maxH, sink, headerOnly, outW, outH);
    }
    if (!tiff_header(data, size)) {
        gOutcome.unsupported = true;  // neither a raw file with a JPEG preview nor a DNG
        return false;
    }
    return decode_dng_sdk(data, size, maxW, maxH, sink, headerOnly, outW, outH);
}

bool dng_turned(const uint8_t* data, size_t size) {
    Stream stream(data, size);
    piex::PreviewImageData preview;
    return find_jpeg_preview(&stream, &preview) > 0;
}

bool warm_up_dng() {
    Sink sink = {-1, static_cast<uint8_t*>(malloc(kStripeBytes)), 0};
    if (sink.buf == nullptr) return false;
    uint32_t w = 0, h = 0;
    bool ok = decode_dng(kWarmupDng, sizeof(kWarmupDng), 0, 0, &sink, true, &w, &h) && w == 16 && h == 16;
    ok = ok && decode_dng(kWarmupDng, sizeof(kWarmupDng), 8, 8, &sink, false, &w, &h);
    free(sink.buf);
    return ok && warm_up_dng_sdk();
}

}  // namespace decoder
