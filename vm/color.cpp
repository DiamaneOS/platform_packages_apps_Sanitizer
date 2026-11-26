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

// RGB profiles retain checked scalar colour descriptions. Only the VM parses encoded ICC bytes.

#include <string.h>
#include <cmath>
#include <initializer_list>
#include "color_description.h"

#include <skcms.h>

#include "image.h"

namespace decoder {

uint32_t gColorSpace = kColorSrgb;
float gColorDescription[16] = {};

namespace {

// The largest ICC profile kept (PNG caps its chunks at 4 MiB in this program, JPEG's APP2 markers allow ~16 MiB).
constexpr size_t kMaxIccBytes = 4u << 20;

struct Xform {
    bool active;
    skcms_ICCProfile src;
    skcms_ICCProfile target;
    const skcms_ICCProfile* dst;
    uint8_t* icc;  // the bytes src points into, held for the worker's life
};
Xform gXform;

// Display P3: the P3 primaries with D65 white adapted to D50, and the sRGB curve (SkNamedGamut::kDisplayP3).
const skcms_ICCProfile* display_p3() {
    static skcms_ICCProfile p3;
    static bool made = false;
    if (!made) {
        skcms_Init(&p3);
        skcms_SetTransferFunction(&p3, skcms_sRGB_TransferFunction());
        const skcms_Matrix3x3 m = {{
                {0.515102f, 0.291965f, 0.157153f},
                {0.241182f, 0.692236f, 0.0665819f},
                {-0.00104941f, 0.0418818f, 0.784378f},
        }};
        skcms_SetXYZD50(&p3, &m);
        made = true;
    }
    return &p3;
}

bool named_profile(uint32_t color, skcms_ICCProfile* profile) {
    skcms_Init(profile);
    skcms_TransferFunction transfer = {1, 1, 0, 0, 0, 0, 0};
    skcms_Matrix3x3 matrix;
    switch (color) {
        case kColorAdobeRgb:
            transfer.g = 2.2f;
            matrix = {{{0.60974f, 0.20528f, 0.14919f},
                       {0.31111f, 0.62567f, 0.06322f},
                       {0.01947f, 0.06087f, 0.74457f}}};
            break;
        case kColorProPhotoRgb:
            transfer = {1.8f, 1, 0, 1.0f / 16, 0.031248f, 0, 0};
            if (!skcms_PrimariesToXYZD50(0.7347f, 0.2653f, 0.1596f, 0.8404f,
                    0.0366f, 0.0001f, 0.34567f, 0.35850f, &matrix)) return false;
            break;
        case kColorBt2020:
            transfer = {1.0f / 0.45f, 1.0f / 1.0993f, 0.0993f / 1.0993f,
                        1.0f / 4.5f, 0.08145f, 0, 0};
            if (!skcms_PrimariesToXYZD50(0.708f, 0.292f, 0.170f, 0.797f,
                    0.131f, 0.046f, 0.3127f, 0.3290f, &matrix)) return false;
            break;
        case kColorLinearSrgb:
            matrix = skcms_sRGB_profile()->toXYZD50;
            break;
        default:
            return false;
    }
    skcms_SetTransferFunction(profile, &transfer);
    skcms_SetXYZD50(profile, &matrix);
    return true;
}

// True when some colour of src lies outside sRGB: its primaries, converted to sRGB without clamping, leave [0, 1].
bool wider_than_srgb(const skcms_ICCProfile* src) {
    const uint8_t primaries[9] = {255, 0, 0, 0, 255, 0, 0, 0, 255};
    float out[9];
    if (!skcms_Transform(primaries, skcms_PixelFormat_RGB_888, skcms_AlphaFormat_Opaque, src, out,
                         skcms_PixelFormat_RGB_fff, skcms_AlphaFormat_Opaque, skcms_sRGB_profile(), 3)) {
        return false;
    }
    for (float v : out) {
        if (v < -1.0f / 255 || v > 1.0f + 1.0f / 255) return true;
    }
    return false;
}

// Matches native normalization of the common numerical transfer functions.
skcms_TransferFunction normalized_transfer(skcms_TransferFunction t) {
    const auto* srgb = skcms_sRGB_TransferFunction();
    const float x[] = {t.g,t.a,t.b,t.c,t.d,t.e,t.f};
    const float y[] = {srgb->g,srgb->a,srgb->b,srgb->c,srgb->d,srgb->e,srgb->f};
    bool same = true;
    for (int i=0; i<7; ++i) same = same && std::fabs(x[i]-y[i]) < 0.001f;
    if (same) return *srgb;
    if (std::fabs(t.a-1)<0.001f && std::fabs(t.b)<0.001f && std::fabs(t.e)<0.001f && t.d<=0) {
        if (std::fabs(t.g-2.2f)<0.001f) return {2.2f,1,0,0,0,0,0};
        if (std::fabs(t.g-1)<0.001f) return {1,1,0,0,0,0,0};
    }
    if (std::fabs(t.c-1)<0.001f && std::fabs(t.f)<0.001f && t.d>=1) return {1,1,0,0,0,0,0};
    return t;
}

bool numerical_transfer(const skcms_ICCProfile& profile, skcms_TransferFunction* transfer) {
    if (profile.has_trc && profile.trc[0].table_entries==0 && profile.trc[1].table_entries==0
            && profile.trc[2].table_entries==0
            && memcmp(&profile.trc[0].parametric,&profile.trc[1].parametric,sizeof(skcms_TransferFunction))==0
            && memcmp(&profile.trc[0].parametric,&profile.trc[2].parametric,sizeof(skcms_TransferFunction))==0) {
        *transfer=normalized_transfer(profile.trc[0].parametric);
        return true;
    }
    if (skcms_TRCs_AreApproximateInverse(&profile,skcms_sRGB_Inverse_TransferFunction())) {
        *transfer=*skcms_sRGB_TransferFunction();
        return true;
    }
    return false;
}

bool profile_matches(const skcms_ICCProfile& src, const skcms_ICCProfile& named) {
    if (!src.has_toXYZD50 || !named.has_toXYZD50) return false;
    for (int row=0; row<3; ++row) for (int col=0; col<3; ++col) {
        const float value=src.toXYZD50.vals[row][col];
        if (!std::isfinite(value) || std::fabs(value-named.toXYZD50.vals[row][col])>0.001f) return false;
    }
    skcms_TransferFunction a,b;
    if (!numerical_transfer(src,&a) || !numerical_transfer(named,&b)) return false;
    const float x[]={a.a,a.b,a.c,a.d,a.e,a.f,a.g};
    const float y[]={b.a,b.b,b.c,b.d,b.e,b.f,b.g};
    for (int i=0; i<7; ++i) {
        if (!std::isfinite(x[i]) || std::fabs(x[i]-y[i]) >= (i==3 ? 0.002f : 0.001f)) return false;
    }
    return true;
}

bool native_srgb_singleton(const skcms_ICCProfile& src, uint32_t* tag) {
    if (!src.has_toXYZD50) return false;
    const auto& matrix=skcms_sRGB_profile()->toXYZD50;
    for (int row=0; row<3; ++row) for (int col=0; col<3; ++col) {
        const float value=src.toXYZD50.vals[row][col];
        if (!std::isfinite(value) || std::fabs(value-matrix.vals[row][col])>=0.01f) return false;
    }
    skcms_TransferFunction transfer;
    if (!numerical_transfer(src,&transfer)) return false;
    const auto* srgb=skcms_sRGB_TransferFunction();
    const skcms_TransferFunction linear={1,1,0,0,0,0,0};
    if (memcmp(&transfer,srgb,sizeof(transfer))==0) { *tag=kColorSrgb;return true; }
    if (memcmp(&transfer,&linear,sizeof(transfer))==0) { *tag=kColorLinearSrgb;return true; }
    return false;
}

bool use_custom_profile(const skcms_ICCProfile& src) {
    skcms_Matrix3x3 inverse;
    if (!src.has_toXYZD50 || !skcms_Matrix3x3_invert(&src.toXYZD50, &inverse)) return false;
    const bool common = src.has_trc && src.trc[0].table_entries==0 && src.trc[1].table_entries==0
            && src.trc[2].table_entries==0
            && memcmp(&src.trc[0].parametric,&src.trc[1].parametric,sizeof(skcms_TransferFunction))==0
            && memcmp(&src.trc[0].parametric,&src.trc[2].parametric,sizeof(skcms_TransferFunction))==0;
    const bool approximate = !common && skcms_TRCs_AreApproximateInverse(&src, skcms_sRGB_Inverse_TransferFunction());
    const skcms_TransferFunction transfer = normalized_transfer(common ? src.trc[0].parametric : *skcms_sRGB_TransferFunction());
    float description[16];
    for (int col=0; col<3; ++col) for (int row=0; row<3; ++row) description[col*3+row]=src.toXYZD50.vals[row][col];
    const float params[] = {transfer.a,transfer.b,transfer.c,transfer.d,transfer.e,transfer.f,transfer.g};
    memcpy(description+9,params,sizeof(params));
    if (!color_description_ok(description) || skcms_TransferFunction_getType(&transfer)==skcms_TFType_Invalid) return false;
    if (!common && !approximate) {
        skcms_Init(&gXform.target);
        skcms_SetTransferFunction(&gXform.target,&transfer);
        skcms_SetXYZD50(&gXform.target,&src.toXYZD50);
        uint8_t probe[4]={128,128,128,255};
        if (!skcms_Transform(probe,skcms_PixelFormat_RGBA_8888,skcms_AlphaFormat_Unpremul,&src,
                probe,skcms_PixelFormat_RGBA_8888,skcms_AlphaFormat_Unpremul,&gXform.target,1)) return false;
        gXform.src=src;
        gXform.dst=&gXform.target;
        gXform.active=true;
    }
    memcpy(gColorDescription,description,sizeof(description));
    gColorSpace=kColorCustom;
    return true;
}

// Sets up the conversion from src, which must point into memory that lives as long as the worker.
void use_profile(const skcms_ICCProfile& src) {
    gXform.active = false;  // a later profile of the same file (an ICC after a default) replaces the earlier one
    if (skcms_ApproximatelyEqualProfiles(&src, skcms_sRGB_profile())) {
        gColorSpace = kColorSrgb;
        return;
    }
    if (native_srgb_singleton(src,&gColorSpace)) return;
    if (profile_matches(src, *display_p3())) {
        gColorSpace = kColorDisplayP3;
        return;
    }
    const uint32_t namedColors[] = {kColorAdobeRgb, kColorProPhotoRgb, kColorBt2020, kColorLinearSrgb};
    for (uint32_t color : namedColors) {
        skcms_ICCProfile named;
        if (named_profile(color, &named) && profile_matches(src, named)) {
            gColorSpace = color;
            return;
        }
    }
    if (use_custom_profile(src)) return;
    bool wide = wider_than_srgb(&src);
    const skcms_ICCProfile* dst = wide ? display_p3() : skcms_sRGB_profile();
    // A profile skcms cannot convert from (checked on one pixel) leaves the pixels as they are, in sRGB.
    uint8_t probe[4] = {128, 128, 128, 255};
    if (!skcms_Transform(probe, skcms_PixelFormat_RGBA_8888, skcms_AlphaFormat_Unpremul, &src, probe,
                         skcms_PixelFormat_RGBA_8888, skcms_AlphaFormat_Unpremul, dst, 1)) {
        gColorSpace = kColorSrgb;
        return;
    }
    gXform.src = src;
    gXform.dst = dst;
    gXform.active = true;
    gColorSpace = wide ? kColorDisplayP3 : kColorSrgb;
}

}  // namespace

void color_reset() {
    arena_free(gXform.icc);
    gXform = {};
    memset(gColorDescription,0,sizeof(gColorDescription));
    gColorSpace = kColorSrgb;
}

void color_from_icc(const uint8_t* icc, size_t len) {
    if (icc == nullptr || len == 0 || len > kMaxIccBytes || gXform.icc != nullptr) return;
    uint8_t* copy = static_cast<uint8_t*>(arena_alloc(len));
    if (copy == nullptr) return;
    memcpy(copy, icc, len);
    skcms_ICCProfile p;
    if (!skcms_Parse(copy, len, &p) || p.data_color_space != skcms_Signature_RGB) {
        arena_free(copy);
        return;  // grey, CMYK, Lab or a broken profile: sRGB, as before
    }
    gXform.icc = copy;
    use_profile(p);
}

void color_from_rgb_metadata(float gamma, const float* chromaticities) {
    skcms_ICCProfile profile;
    skcms_Init(&profile);
    skcms_Matrix3x3 matrix = skcms_sRGB_profile()->toXYZD50;
    if (chromaticities != nullptr) {
        skcms_Matrix3x3 candidate;
        if (skcms_PrimariesToXYZD50(chromaticities[2], chromaticities[3],
                chromaticities[4], chromaticities[5], chromaticities[6], chromaticities[7],
                chromaticities[0], chromaticities[1], &candidate)) {
            matrix = candidate;
        }
    }
    if (!std::isfinite(gamma) || gamma < 0) return;
    const skcms_TransferFunction transfer = gamma == 0 ? *skcms_sRGB_TransferFunction()
            : skcms_TransferFunction{gamma, 1, 0, 0, 0, 0, 0};
    if (skcms_TransferFunction_getType(&transfer) == skcms_TFType_Invalid) return;
    skcms_SetTransferFunction(&profile, &transfer);
    skcms_SetXYZD50(&profile, &matrix);
    use_profile(profile);
}

void color_from_cicp(uint32_t primaries, uint32_t transfer) {
    if (primaries == 9 && (transfer == 16 || transfer == 18)) {
        gXform.active = false;
        gColorSpace = transfer == 16 ? kColorBt2020Pq : kColorBt2020Hlg;
        return;
    }
    if (primaries == 1 && transfer == 8) {
        gXform.active = false;
        gColorSpace = kColorLinearSrgb;
        return;
    }
    // Other HDR primaries need a general colour description rather than a different named tag.
    if (transfer == 16 || transfer == 18) return;
    skcms_ICCProfile p;
    skcms_Init(&p);
    skcms_SetTransferFunction(&p, skcms_sRGB_TransferFunction());
    skcms_Matrix3x3 m;
    switch (primaries) {
        case 12:  // SMPTE EG 432-1: Display P3
            gColorSpace = kColorDisplayP3;
            return;
        case 9:  // BT.2020
            if (!skcms_PrimariesToXYZD50(0.708f, 0.292f, 0.170f, 0.797f, 0.131f, 0.046f, 0.3127f, 0.3290f, &m)) return;
            break;
        default:  // BT.709 / sRGB (1), unspecified (2) and the rest: sRGB, as before
            return;
    }
    skcms_SetXYZD50(&p, &m);
    use_profile(p);
}

void color_adobe_rgb() {
    // SkNamedTransferFn::k2Dot2 and SkNamedGamut::kAdobeRGB, the profile SkRawCodec gives a raw file's preview.
    skcms_ICCProfile p;
    skcms_Init(&p);
    const skcms_TransferFunction k2Dot2 = {2.2f, 1, 0, 0, 0, 0, 0};
    skcms_SetTransferFunction(&p, &k2Dot2);
    const skcms_Matrix3x3 m = {{
            {0.60974f, 0.20528f, 0.14919f},
            {0.31111f, 0.62567f, 0.06322f},
            {0.01947f, 0.06087f, 0.74457f},
    }};
    skcms_SetXYZD50(&p, &m);
    use_profile(p);
}

void color_apply(uint8_t* row, uint32_t w, bool premultiplied) {
    if (!gXform.active) return;
    skcms_AlphaFormat a = premultiplied ? skcms_AlphaFormat_PremulAsEncoded : skcms_AlphaFormat_Unpremul;
    skcms_Transform(row, skcms_PixelFormat_RGBA_8888, a, &gXform.src, row, skcms_PixelFormat_RGBA_8888, a,
                    gXform.dst, w);
}

void color_apply16(uint8_t* row, uint32_t w, bool premultiplied) {
    if (!gXform.active) return;
    const skcms_AlphaFormat alpha = premultiplied ? skcms_AlphaFormat_PremulAsEncoded
                                                : skcms_AlphaFormat_Unpremul;
    skcms_Transform(row, skcms_PixelFormat_RGBA_16161616LE, alpha, &gXform.src,
                    row, skcms_PixelFormat_RGBA_16161616LE, alpha, gXform.dst, w);
}

void color_warm_up() {
    skcms_DisableRuntimeCPUDetection();
    // Both sample widths and alpha modes initialize their transforms in the broker before any worker is forked.
    skcms_ICCProfile p;
    skcms_Init(&p);
    skcms_SetTransferFunction(&p, skcms_sRGB_TransferFunction());
    skcms_Matrix3x3 m;
    if (skcms_PrimariesToXYZD50(0.708f, 0.292f, 0.170f, 0.797f, 0.131f, 0.046f, 0.3127f, 0.3290f, &m)) {
        skcms_SetXYZD50(&p, &m);
        // Profile preservation must still initialize every row transform before a worker is forked.
        for (bool premultiplied : {false, true}) {
            const skcms_AlphaFormat alpha = premultiplied ? skcms_AlphaFormat_PremulAsEncoded
                                                         : skcms_AlphaFormat_Unpremul;
            uint8_t px[8] = {10, 200, 30, 255, 100, 5, 128, 128};
            const uint16_t samples[8] = {2570, 51400, 7710, 65535, 25700, 1285, 32896, 32896};
            uint8_t wide[16];
            for (size_t i=0; i<8; ++i) {
                wide[2*i]=static_cast<uint8_t>(samples[i]);
                wide[2*i+1]=static_cast<uint8_t>(samples[i]>>8);
            }
            const bool bytesReady = skcms_Transform(px,skcms_PixelFormat_RGBA_8888,alpha,&p,
                    px,skcms_PixelFormat_RGBA_8888,alpha,display_p3(),2);
            const bool wideReady = skcms_Transform(wide,skcms_PixelFormat_RGBA_16161616LE,alpha,&p,
                    wide,skcms_PixelFormat_RGBA_16161616LE,alpha,display_p3(),2);
            if (!bytesReady || !wideReady) __builtin_trap();
        }
    }
    color_reset();
}

}  // namespace decoder
