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

package de.diamaneos.sanitizer.decode;

/**
 * Fuzz target: the callers' checks of the decode service's answers (DecodeChecks, the one copy that MediaProvider,
 * SystemUI and the system server compile byte for byte), on answers with fuzzed fields, and the stripe reads that
 * follow an accepted thumbnail or animation, as VmDecode in frameworks/base and MediaProvider make them: the stripe's
 * place in the frame computed as the callers compute it, in int.
 *
 * <p>Whatever DecodeChecks accepts must meet the contract (IDecodeService and its parcelables), checked here on its
 * own: statuses, formats, sizes within the box, pixel and byte caps, stripe sizes, gain map parameters, frame counts
 * and durations, and every metadata field, its text free of control, bidi and zero-width characters.
 */
public final class DecodeChecksFuzz {
    public static final String[] COVERED = {"de.diamaneos.sanitizer.decode.DecodeChecks"};

    public static final byte[][] DICTIONARY = {
        le(65535), le(65536), le(8 << 20), le((8 << 20) + 1), le(262144), le(1024), le(1025), le(-1), le(270),
        le(90), le(32 << 20),
    };

    static byte[] le(int v) {
        return new byte[] {(byte) v, (byte) (v >>> 8), (byte) (v >>> 16), (byte) (v >>> 24)};
    }

    static final long NOW = 1_763_600_000_000L;
    static final long DAY = 86_400_000L;

    static final class In {
        final byte[] d;
        int at;

        In(byte[] d) {
            this.d = d;
        }

        int u8() {
            return at < d.length ? d[at++] & 0xff : (at++ & 0);
        }

        int i32() {
            return u8() | u8() << 8 | u8() << 16 | u8() << 24;
        }

        long i64() {
            return (i32() & 0xffffffffL) | (long) i32() << 32;
        }

        float f32() {
            return Float.intBitsToFloat(i32());
        }

        double f64() {
            return Double.longBitsToDouble(i64());
        }

        static final char[] PALETTE = {'a', 'Z', '0', '9', ' ', '.', '/', ':', '-', '_', '~', '\0', '\n', '\t', 0x7f,
            0x85, 0x9f, 0xa0, 0x61c, 0x180e, 0x200b, 0x200c, 0x200d, 0x200e, 0x200f, 0x2028, 0x2029, 0x202a, 0x202e,
            0x2060, 0x2066, 0x2069, 0xfeff, 0xd83d, 0xde00, 0xdc00, 0x65e5, 0xe9, 0xfffd, 0xfff9};

        /** A string from the palette or raw UTF-16 units, or null. */
        String str() {
            int n = u8();
            if (n == 255) return null;
            if (n > 200) n = 200 + (n - 200) * 8;
            StringBuilder s = new StringBuilder();
            for (int i = 0; i < n; i++) {
                int c = u8();
                s.append(c < 200 ? PALETTE[c % PALETTE.length] : (char) (u8() | u8() << 8));
            }
            return s.toString();
        }

        float[] floats() {
            int n = u8();
            if (n == 255) return null;
            float[] f = new float[n % 20];
            for (int i = 0; i < f.length; i++) f[i] = f32();
            return f;
        }

        int[] ints() {
            int n = u8() | u8() << 8;
            if (n == 0xffff) return null;
            int[] v = new int[n % 1100];
            for (int i = 0; i < v.length; i++) v[i] = u8() < 250 ? u8() | u8() << 8 : i32();
            return v;
        }
    }

    static void check(boolean ok, String what) {
        if (!ok) throw new AssertionError(what);
    }

    static boolean status(int s) {
        return s >= IDecodeService.STATUS_OK && s <= IDecodeService.STATUS_INVALID;
    }

    static boolean format(int f) {
        return f >= IDecodeService.FORMAT_JPEG && f <= IDecodeService.FORMAT_WBMP;
    }

    /** No control, line separator, bidi or zero-width character, no unpaired surrogate, at most max units. */
    static boolean cleanText(String s, int max) {
        if (s == null || s.length() > max) return false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c < 0x20 || c >= 0x7f && c <= 0x9f || c == 0x2028 || c == 0x2029 || c == 0x061c || c == 0x200e
                    || c == 0x200f || c >= 0x202a && c <= 0x202e || c >= 0x2066 && c <= 0x2069 || c == 0x180e
                    || c >= 0x200b && c <= 0x200d || c == 0x2060 || c == 0xfeff) {
                return false;
            }
            if (Character.isHighSurrogate(c)) {
                if (i + 1 == s.length() || !Character.isLowSurrogate(s.charAt(i + 1))) return false;
                i++;
            } else if (Character.isLowSurrogate(c)) {
                return false;
            }
        }
        return true;
    }

    static boolean charset(String s, int max, String allowed) {
        if (s == null || s.length() > max) return false;
        for (char c : s.toCharArray()) {
            if (allowed.indexOf(c) < 0) return false;
        }
        return true;
    }

    static final String DIGITS = "0123456789";
    static final String LETTERS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

    static void gainParams(float[] p) {
        check(p != null && p.length == IDecodeService.GAINMAP_PARAMS, "gain parameter count");
        for (float v : p) check(!Float.isNaN(v) && !Float.isInfinite(v), "gain parameter " + v);
        for (int c = 0; c < 3; c++) {
            check(p[c] >= 1f / 65536 && p[c] <= p[3 + c] && p[3 + c] <= 65536, "gain ratios");
            check(p[6 + c] > 0 && p[6 + c] <= 16, "gamma");
            check(p[9 + c] >= 0 && p[9 + c] <= 1 && p[12 + c] >= 0 && p[12 + c] <= 1, "epsilons");
        }
        check(p[15] >= 1 && p[15] <= p[16] && p[16] <= 65536, "display ratios");
    }

    /** A stripe: the natural length, empty and so premultiplied, or one colour above alpha, or another length. */
    static byte[] stripe(In in, long natural, boolean opaque) {
        int c = in.u8() % 8;
        int n = (int) Math.min(natural, 1 << 20);
        if (c == 6) n = Math.max(0, n + (in.u8() - 128) * (in.u8() % 2 == 0 ? 1 : 4));
        if (c == 5 && in.u8() < 16) return null;
        byte[] s = new byte[n];
        if (opaque) for (int i = 3; i < n; i += 4) s[i] = (byte) 255;
        if (c == 7 && n >= 4) {
            int px = (in.u8() | in.u8() << 8) % (n / 4);
            s[px * 4 + (in.u8() % 4)] = (byte) (opaque ? 0x7f : 1);
        }
        return s;
    }

    /**
     * The stripe reads after an accepted answer: every stripe the callers ask for, each accepted one exactly its rows,
     * placed in the frame at the offset the callers compute in int, inside the frame. Indexes outside are refused.
     */
    static void stripes(In in, int width, int rows, int stripeRows, long cap, boolean gain, Thumbnail t, Frames f) {
        int rowBytes = width * 4;
        long frame = (long) rowBytes * rows;
        check(frame <= cap && (int) frame == frame, "frame of " + frame + " bytes");
        int count = (rows + stripeRows - 1) / stripeRows;
        for (int k = 0; k < Math.min(count, 48); k++) {
            int i = k < 40 ? k : count - 48 + k;
            if (i < 0 || i >= count) continue;
            long first = (long) i * stripeRows;
            long natural = Math.min(stripeRows, rows - first) * rowBytes;
            byte[] s = stripe(in, natural, gain);
            String bad = gain ? DecodeChecks.checkGainmap(t, i, s) : t != null ? DecodeChecks.check(t, i, s)
                    : DecodeChecks.check(f, i, s);
            if (bad != null) continue;
            check(s.length == natural, "stripe " + i + " of " + s.length + " bytes accepted, " + natural + " expected");
            long at = (long) i * stripeRows * rowBytes;
            check(at == i * stripeRows * rowBytes, "stripe offset overflows int");
            check(at >= 0 && at + s.length <= frame, "stripe " + i + " outside the frame");
            for (int p = 0; p + 3 < s.length; p += 4) {
                int a = s[p + 3] & 0xff;
                check(gain ? a == 255 : (s[p] & 0xff) <= a && (s[p + 1] & 0xff) <= a && (s[p + 2] & 0xff) <= a,
                        "stripe pixel");
            }
        }
        for (int i : new int[] {-1, count, Integer.MAX_VALUE, Integer.MIN_VALUE}) {
            byte[] s = new byte[rowBytes];
            String bad = gain ? DecodeChecks.checkGainmap(t, i, s) : t != null ? DecodeChecks.check(t, i, s)
                    : DecodeChecks.check(f, i, s);
            check(bad != null, "stripe index " + i + " of " + count + " accepted");
        }
    }

    public static void fuzz(byte[] data) {
        run(data);
    }

    /** Runs one input and answers whether DecodeChecks accepted the answer (the replay test checks its seeds). */
    public static boolean run(byte[] data) {
        In in = new In(data);
        switch (in.u8() % 5) {
            case 0: {
                ImageInfo i = new ImageInfo();
                i.status = in.i32();
                i.format = in.i32();
                i.width = in.i32();
                i.height = in.i32();
                i.animated = (in.u8() & 1) != 0;
                if (DecodeChecks.check(i) != null) return false;
                check(status(i.status), "status " + i.status);
                if (i.status == IDecodeService.STATUS_OK) {
                    check(format(i.format) && i.width >= 1 && i.height >= 1 && i.width <= 65535 && i.height <= 65535,
                            "probe size");
                    check(!i.animated || DecodeChecks.mayBeAnimated(i.format), "animated " + i.format);
                }
                return true;
            }
            case 1: {
                Thumbnail t = new Thumbnail();
                t.status = in.i32();
                t.width = in.i32();
                t.height = in.i32();
                t.stripeRows = in.i32();
                t.rotation = in.i32();
                t.handle = in.i64();
                t.colorSpace = in.i32();
                t.gainmapWidth = in.i32();
                t.gainmapHeight = in.i32();
                t.gainmapStripeRows = in.i32();
                t.gainmapParams = in.floats();
                t.mirrored = (in.u8() & 1) != 0;
                int maxW = in.i32(), maxH = in.i32();
                if (DecodeChecks.check(t, maxW, maxH) != null) return false;
                check(status(t.status), "status " + t.status);
                if (t.status != IDecodeService.STATUS_OK) return true;
                boolean turned = t.rotation == 90 || t.rotation == 270;
                check(turned || t.rotation == 0 || t.rotation == 180, "rotation " + t.rotation);
                check(t.width >= 1 && t.height >= 1 && t.width <= (turned ? maxH : maxW)
                        && t.height <= (turned ? maxW : maxH) && t.width <= 65535 && t.height <= 65535, "box");
                check((long) t.width * t.height <= IDecodeService.MAX_PIXELS, "pixels");
                check(t.stripeRows >= 1 && (long) t.stripeRows * t.width * 4 <= IDecodeService.MAX_STRIPE_BYTES,
                        "stripe rows");
                check(t.handle != 0, "handle 0");
                check(t.colorSpace == 0 || t.colorSpace == 1, "colour space");
                stripes(in, t.width, t.height, t.stripeRows, 4L * IDecodeService.MAX_PIXELS, false, t, null);
                if (t.gainmapWidth != 0 || t.gainmapHeight != 0) {
                    check(t.gainmapWidth >= 1 && t.gainmapHeight >= 1 && t.gainmapWidth <= t.width
                            && t.gainmapHeight <= t.height, "gain map size");
                    check(t.gainmapStripeRows >= 1
                            && (long) t.gainmapStripeRows * t.gainmapWidth * 4 <= IDecodeService.MAX_STRIPE_BYTES,
                            "gain map stripe rows");
                    gainParams(t.gainmapParams);
                    stripes(in, t.gainmapWidth, t.gainmapHeight, t.gainmapStripeRows, 4L * IDecodeService.MAX_PIXELS,
                            true, t, null);
                } else {
                    check(t.gainmapParams == null || t.gainmapParams.length == 0, "gain parameters without a map");
                }
                return true;
            }
            case 2: {
                Frames f = new Frames();
                f.status = in.i32();
                f.width = in.i32();
                f.height = in.i32();
                f.frameCount = in.i32();
                f.loopCount = in.i32();
                f.durations = in.ints();
                f.colorSpace = in.i32();
                f.stripeRows = in.i32();
                f.handle = in.i64();
                int maxW = in.i32(), maxH = in.i32();
                if (DecodeChecks.check(f, maxW, maxH) != null) return false;
                check(status(f.status), "status " + f.status);
                if (f.status != IDecodeService.STATUS_OK) return true;
                check(f.width >= 1 && f.height >= 1 && f.width <= maxW && f.height <= maxH && f.width <= 65535
                        && f.height <= 65535, "box");
                check(f.frameCount >= 1 && f.frameCount <= IDecodeService.MAX_FRAMES, "frame count");
                long bytes = (long) f.frameCount * f.width * f.height * 4;
                check(bytes <= IDecodeService.MAX_FRAMES_BYTES, "frames of " + bytes + " bytes");
                check(f.loopCount >= 0 && f.loopCount <= 65535, "loop count");
                check(f.durations != null && f.durations.length == f.frameCount, "durations");
                for (int d : f.durations) check(d >= 0 && d <= IDecodeService.MAX_FRAME_MILLIS, "duration " + d);
                check(f.colorSpace == 0 || f.colorSpace == 1, "colour space");
                check(f.stripeRows >= 1 && (long) f.stripeRows * f.width * 4 <= IDecodeService.MAX_STRIPE_BYTES,
                        "stripe rows");
                check(f.handle != 0, "handle 0");
                // MediaProvider reads them into one tall image: frameCount * height rows of width * 4 bytes.
                stripes(in, f.width, f.frameCount * f.height, f.stripeRows, IDecodeService.MAX_FRAMES_BYTES, false,
                        null, f);
                return true;
            }
            case 3: {
                MetadataRecord m = new MetadataRecord();
                m.status = in.i32();
                m.format = in.i32();
                m.width = in.i32();
                m.height = in.i32();
                m.orientation = in.i32();
                m.dateTakenMillis = in.u8() < 128 ? in.i64() : new long[] {-1, 0, NOW, NOW + DAY, NOW + DAY + 1,
                        -2208988800000L - DAY, 253402300799999L + DAY + 1}[in.u8() % 7];
                m.offsetKnown = (in.u8() & 1) != 0;
                m.latitude = in.u8() < 128 ? in.f64() : new double[] {Double.NaN, 90, -90, 90.0000001, 0}[in.u8() % 5];
                m.longitude = in.u8() < 128 ? in.f64() : new double[] {Double.NaN, 180, -180, -180.1, 0}[in.u8() % 5];
                m.description = in.str();
                m.exposureTime = in.str();
                m.fNumber = in.str();
                m.iso = in.str();
                m.sceneCaptureType = in.str();
                m.documentId = in.str();
                m.instanceId = in.str();
                m.originalDocumentId = in.str();
                m.specialFormat = in.i32();
                long now = in.u8() < 200 ? NOW : in.i64();
                DecodeChecks.dropFutureDate(m, now);
                if (DecodeChecks.check(m, now) != null) return false;
                check(status(m.status), "status " + m.status);
                if (m.status != IDecodeService.STATUS_OK) return true;
                check(format(m.format) && m.width >= 1 && m.height >= 1 && m.width <= 65535 && m.height <= 65535,
                        "record size");
                check(m.orientation == -1 || m.orientation == 0 || m.orientation == 90 || m.orientation == 180
                        || m.orientation == 270, "orientation");
                if (m.dateTakenMillis == -1) {
                    check(!m.offsetKnown, "offset without a date");
                } else {
                    check(m.dateTakenMillis >= -2208988800000L - DAY && m.dateTakenMillis <= 253402300799999L + DAY,
                            "date " + m.dateTakenMillis);
                    check(now > Long.MAX_VALUE - DAY || m.dateTakenMillis <= now + DAY, "a date in the future kept");
                }
                boolean noLat = Double.isNaN(m.latitude), noLon = Double.isNaN(m.longitude);
                check(noLat == noLon && (noLat || Math.abs(m.latitude) <= 90 && Math.abs(m.longitude) <= 180),
                        "position");
                check(cleanText(m.description, IDecodeService.MAX_TEXT_CHARS), "description");
                for (String n : new String[] {m.exposureTime, m.fNumber, m.iso, m.sceneCaptureType}) {
                    check(charset(n, IDecodeService.MAX_NUMBER_CHARS, DIGITS + "./ "), "number " + n);
                }
                for (String n : new String[] {m.documentId, m.instanceId, m.originalDocumentId}) {
                    check(charset(n, IDecodeService.MAX_ID_CHARS, LETTERS + DIGITS + ":.-_"), "identifier " + n);
                }
                int sf = m.specialFormat, f = m.format;
                check(sf == 0 || sf == 1 && f == IDecodeService.FORMAT_GIF || sf == 3 && f == IDecodeService.FORMAT_WEBP
                        || sf == 2 && (f == IDecodeService.FORMAT_JPEG || f == IDecodeService.FORMAT_PNG
                        || f == IDecodeService.FORMAT_WEBP || f == IDecodeService.FORMAT_HEIF
                        || f == IDecodeService.FORMAT_AVIF), "special format " + sf);
                return true;
            }
            default: {
                float[] p = in.floats();
                if (!DecodeChecks.gainmapParams(p)) return false;
                gainParams(p);
                return true;
            }
        }
    }
}
