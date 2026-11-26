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

// A DNG without a JPEG preview, developed by the DNG SDK (external/dng_sdk) as Skia's SkRawCodec does on Android
// (SkDngImage): parsed, its raw image read, linearised and demosaiced at a preferred size, rendered to 8-bit sRGB.
// The SDK reports every problem by a C++ exception, so this one file is built with exceptions and every one of them
// ends here as a failed decode. It reads the file from memory only (dng_stream over the mapped input), allocates
// through malloc (the worker's arena) and runs on one thread (dng_host's own one area task thread).

#include <errno.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <algorithm>
#include <memory>

#include "dng_1d_function.h"
#include "dng_color_space.h"
#include "dng_exceptions.h"
#include "dng_host.h"
#include "dng_image.h"
#include "dng_info.h"
#include "dng_memory.h"
#include "dng_negative.h"
#include "dng_pixel_buffer.h"
#include "dng_rect.h"
#include "dng_render.h"
#include "dng_resample.h"
#include "dng_stream.h"
#include "dng_xmp_sdk.h"
#include "expat.h"
#include "image.h"
#include "src/piex.h"
#include "warmup_formats.h"

namespace decoder {
namespace {

class PiexStream : public piex::StreamInterface {
  public:
    PiexStream(const uint8_t* data, size_t size) : mData(data), mSize(size) {}
    piex::Error GetData(const size_t offset, const size_t length, uint8_t* data) override {
        if (offset > mSize || length > mSize - offset) return piex::kFail;
        memcpy(data, mData + offset, length);
        return piex::kOk;
    }

  private:
    const uint8_t* mData;
    size_t mSize;
};

}  // namespace

bool decode_dng_sdk(const uint8_t* data, size_t size, uint32_t maxW, uint32_t maxH, Sink* sink, bool headerOnly,
                    uint32_t* outW, uint32_t* outH) {
    if (size > 0xffffffffu) return false;
    try {
        dng_memory_allocator allocator;
        dng_host host(&allocator);
        // The stream's offset in its file is 0, not "unknown": the SDK's unknown offset overflows (as in Skia).
        dng_stream stream(data, static_cast<uint32>(size), 0);
        dng_info info;
        host.ValidateSizes();
        info.Parse(host, stream);
        info.PostParse(host);
        if (!info.IsValidDNG()) {
            gOutcome.unsupported = true;  // a TIFF, not a DNG
            return false;
        }
        std::unique_ptr<dng_negative> negative(host.Make_dng_negative());
        negative->Parse(host, stream, info);
        negative->PostParse(host, stream, info);
        negative->SynchronizeMetadata();
        // The image's size, as Skia gives it: piex's full size when piex reads the file, else the default crop.
        uint32_t fullW = static_cast<uint32_t>(negative->DefaultCropSizeH().As_real64());
        uint32_t fullH = static_cast<uint32_t>(negative->DefaultCropSizeV().As_real64());
        PiexStream piexStream(data, size);
        piex::PreviewImageData piexData;
        if (piex::IsRaw(&piexStream) && piex::GetPreviewImageData(&piexStream, &piexData) == piex::kOk &&
            piexData.full_width != 0 && piexData.full_height != 0) {
            fullW = piexData.full_width;
            fullH = piexData.full_height;
        }
        if (fullW == 0 || fullH == 0 || fullW > kMaxDimension || fullH > kMaxDimension) return false;
        if (headerOnly) {
            *outW = fullW;
            *outH = fullH;
            gOutcome.hasAlpha = false;  // as Skia's SkRawCodec: developed raw pixels are opaque
            return true;
        }
        // Rendered close to the size asked for (the SDK scales by integer factors while demosaicing), then fitted.
        uint32_t boxW, boxH;
        fit_box(fullW, fullH, maxW, maxH, &boxW, &boxH);
        host.SetPreferredSize(std::max(boxW, boxH));
        host.ValidateSizes();
        negative->ReadStage1Image(host, stream, info);
        if (info.fMaskIndex != -1) negative->ReadTransparencyMask(host, stream, info);
        negative->ValidateRawImageDigest(host);
        if (negative->IsDamaged()) return false;
        const int32 kMosaicPlane = -1;
        negative->BuildStage2Image(host);
        negative->BuildStage3Image(host, kMosaicPlane);
        dng_render render(host, *negative);
        render.SetFinalSpace(dng_space_sRGB::Get());
        render.SetFinalPixelType(ttByte);
        dng_point stage3 = negative->Stage3Image()->Size();
        render.SetMaximumSize(std::max(stage3.h, stage3.v));
        std::unique_ptr<dng_image> image(render.Render());
        if (!image) return false;
        const dng_point imageSize = image->Size();
        if (imageSize.h <= 0 || imageSize.v <= 0) return false;
        const uint32_t w = static_cast<uint32_t>(imageSize.h), h = static_cast<uint32_t>(imageSize.v);
        uint8_t* rgb = static_cast<uint8_t*>(arena_alloc(static_cast<size_t>(w) * 3));
        uint8_t* row = static_cast<uint8_t*>(arena_alloc(static_cast<size_t>(w) * 4));
        Scaler scaler = {};
        bool ok = rgb != nullptr && row != nullptr && start_output(&scaler, w, h, maxW, maxH, sink);
        dng_pixel_buffer buffer;
        buffer.fData = rgb;
        buffer.fPlane = 0;
        buffer.fPlanes = 3;
        buffer.fColStep = 3;
        buffer.fPlaneStep = 1;
        buffer.fPixelType = ttByte;
        buffer.fPixelSize = 1;
        buffer.fRowStep = static_cast<int32>(w) * 3;
        for (uint32_t y = 0; ok && y < h && !region_done(); y++) {
            buffer.fArea = dng_rect(static_cast<int32>(y), 0, static_cast<int32>(y) + 1, static_cast<int32>(w));
            image->Get(buffer, dng_image::edge_zero);
            for (uint32_t x = 0; x < w; x++) {
                row[x * 4] = rgb[x * 3];
                row[x * 4 + 1] = rgb[x * 3 + 1];
                row[x * 4 + 2] = rgb[x * 3 + 2];
                row[x * 4 + 3] = 255;
            }
            ok = scaler_push(&scaler, row);
        }
        ok = ok && scaler_done(&scaler);
        scaler_free(&scaler);
        arena_free(row);
        arena_free(rgb);
        return ok && sink_flush(sink);
    } catch (...) {
        return false;  // a dng_exception (a broken file, or the arena short), or any other
    }
}

bool warm_up_dng_sdk() {
    // The first C++ exception a process throws sets up the unwinder and the exception globals with system calls a
    // worker may not make. One is thrown and caught here, in the broker, and one from inside the SDK (a DNG cut short).
    bool thrown = false;
    try {
        ThrowProgramError("warm-up");
    } catch (const dng_exception&) {
        thrown = true;
    }
    // The SDK's constant objects (colour spaces and their curves, the identity curve, the bicubic kernel) are made on
    // first use: all of them here, so a worker never makes one, whatever path its file takes through the render.
    const dng_color_space* spaces[] = {
            &dng_space_sRGB::Get(),        &dng_space_AdobeRGB::Get(),        &dng_space_ColorMatch::Get(),
            &dng_space_DisplayP3::Get(),   &dng_space_Rec2020::Get(),         &dng_space_ProPhoto::Get(),
            &dng_space_GrayGamma18::Get(), &dng_space_GrayGamma22::Get(),     &dng_space_sRGB_Linear::Get(),
            &dng_space_AdobeRGB_Linear::Get(), &dng_space_ProPhoto_Linear::Get(), &dng_space_Gray_Linear::Get(),
            &dng_space_LinearP3::Get(),    &dng_space_Rec2020_Linear::Get(),
    };
    for (const dng_color_space* space : spaces) (void)space->GammaFunction().Evaluate(0.5);
    (void)dng_1d_identity::Get().Evaluate(0.5);
    (void)dng_resample_bicubic::Get().Extent();
    // The XMP toolkit, which reads a DNG's XMP packet, sets up its namespace tables once per process.
    dng_xmp_sdk::InitializeSDK();
    uint32_t w = 0, h = 0;
    return thrown && !decode_dng_sdk(kWarmupDng, 64, 0, 0, nullptr, true, &w, &h);
}

namespace {
uint64_t gXmlSalt = 0;  // a worker's, from the kernel before its lockdown: never 0 there
}  // namespace

bool xml_salt_for_worker() {
    uint64_t salt = 0;
    while (salt == 0) {
        long n = syscall(__NR_getrandom, &salt, sizeof(salt), 0);  // the build machine's libc has no wrapper
        if (n < 0 && errno == EINTR) continue;
        if (n != static_cast<long>(sizeof(salt))) return false;
    }
    gXmlSalt = salt;
    return true;
}

}  // namespace decoder

// The XMP toolkit parses a DNG's XMP packet with expat, which seeds the hash salt of every new parser from the kernel
// (getrandom, /dev/urandom or arc4random), a system call a worker may not make. In a worker the link sends parser
// creation here (Android.bp, --wrap) and the parser gets the worker's own salt, read before its lockdown: the same
// protection against colliding names, without the call. The broker and the zygote parse (the warm-up) as before.
extern "C" {
XML_Parser __real_XML_ParserCreateNS(const XML_Char* encoding, XML_Char separator);
XML_Parser __wrap_XML_ParserCreateNS(const XML_Char* encoding, XML_Char separator) {
    XML_Parser parser = __real_XML_ParserCreateNS(encoding, separator);
    if (parser != nullptr && decoder::arena_in_worker()) {
        if (decoder::gXmlSalt == 0 || !XML_SetHashSalt(parser, static_cast<unsigned long>(decoder::gXmlSalt))) {
            XML_ParserFree(parser);
            return nullptr;  // never a parser that would ask the kernel: the XMP toolkit reports a failure
        }
    }
    return parser;
}
}

// The DNG SDK decodes JPEG XL tiles through libjxl's own thread runner, set to one thread: no thread starts, but the
// runner still wakes its condition variable whenever it is set up or taken down. bionic's wake is always a futex call,
// a system call strict seccomp answers by killing the worker (glibc skips it without waiters). A worker is one thread
// (nothing starts another, RLIMIT_NPROC 0), so nothing ever waits on a condition there: the device link sends both
// wakes here (Android.bp, --wrap), and in a worker they return at once. The broker and the zygote wake as before.
#ifdef __BIONIC__
#include <pthread.h>
extern "C" {
int __real_pthread_cond_broadcast(pthread_cond_t* c);
int __real_pthread_cond_signal(pthread_cond_t* c);
int __wrap_pthread_cond_broadcast(pthread_cond_t* c) {
    return decoder::arena_in_worker() ? 0 : __real_pthread_cond_broadcast(c);
}
int __wrap_pthread_cond_signal(pthread_cond_t* c) {
    return decoder::arena_in_worker() ? 0 : __real_pthread_cond_signal(c);
}
}
#endif
