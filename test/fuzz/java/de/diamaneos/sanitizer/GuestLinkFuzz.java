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

package de.diamaneos.sanitizer;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Random;

/**
 * Fuzz target: the decode service's reading of the decoder VM's replies (GuestLink, the real class) on one link,
 * for up to three calls in a row. The input picks the calls, how the VM's bytes arrive (whole or in drips), whether
 * the pixel budget is granted, and the replies: either raw bytes, or replies built from fuzzed fields in the shape
 * vm/proto.h gives them, with pixels, gain maps, frames and metadata records made from a few input bytes, so that
 * large images cost little input.
 *
 * <p>Every call must end in a ProtocolException that breaks the link, or in an answer that meets vm/proto.h, checked
 * here on its own: statuses, formats, sizes within the request's box, pixel lengths and premultiplied pixels, gain
 * maps, frames, metadata fields, the bytes the answer took from the stream (header, payload, trailer, nothing more),
 * and the pixel budget (held exactly while the answer holds pixels, never leaked). A link kept after a call is in
 * step with the stream: the next call reads the next reply.
 */
public final class GuestLinkFuzz {
    public static final String[] COVERED = {"de.diamaneos.sanitizer.GuestLink"};

    public static final byte[][] DICTIONARY = {
        le(GuestLink.REPLY_MAGIC), le(GuestLink.END_MAGIC), le(GuestLink.META_MAGIC), le(GuestLink.GAIN_MAGIC),
        le(GuestLink.REQUEST_MAGIC), le(GuestLink.MAX_PIXELS), le(GuestLink.MAX_FRAMES_BYTES), le(GuestLink.MAX_FRAMES),
        le(GuestLink.MAX_DIMENSION), le(GuestLink.MIRRORED), le(GuestLink.MIRRORED | 90),
    };

    static byte[] le(int v) {
        return ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(v).array();
    }

    /** A cursor over the input: zeros past its end. */
    static final class In {
        final byte[] d;
        int at;

        In(byte[] d) {
            this.d = d;
        }

        int u8() {
            return at < d.length ? d[at++] & 0xff : (at++ & 0);
        }

        int u16() {
            return u8() | u8() << 8;
        }

        int i32() {
            return u16() | u16() << 16;
        }

        boolean bit() {
            return (u8() & 1) != 0;
        }

        int left() {
            return Math.max(0, d.length - at);
        }

        byte[] rest() {
            byte[] r = java.util.Arrays.copyOfRange(d, Math.min(at, d.length), d.length);
            at = d.length;
            return r;
        }
    }

    /** The link in memory: replies from one stream, at most {@code drip} bytes a read; requests recorded. */
    static final class Mem implements GuestLink.Channel {
        final byte[] replies;
        final int drip;
        int at;
        int timeoutAt = Integer.MAX_VALUE; // the deadline passes when the stream reaches this byte
        boolean threwDeadline;
        boolean closed;
        final ByteArrayOutputStream requests = new ByteArrayOutputStream();

        Mem(byte[] replies, int drip) {
            this.replies = replies;
            this.drip = drip;
        }

        @Override
        public int read(byte[] b, int off, int len, long deadline) throws IOException {
            if (closed) throw new IOException("closed");
            if (len <= 0) throw new AssertionError("a read of " + len + " bytes");
            if (at >= timeoutAt) {
                threwDeadline = true;
                throw new java.io.InterruptedIOException("deadline");
            }
            int n = Math.min(Math.min(len, drip), replies.length - at);
            System.arraycopy(replies, at, b, off, n);
            at += n;
            return n;
        }

        @Override
        public void write(byte[] b, int off, int len, long deadline) throws IOException {
            if (closed) throw new IOException("closed");
            requests.write(b, off, len);
        }

        @Override
        public void close() {
            closed = true;
        }
    }

    /** The service's pixel budget: grants by policy, and must end where it started once every answer gave back. */
    static final class Budget implements GuestLink.Budget {
        final int policy;
        final long limit;
        long held;
        int asked;

        Budget(int policy, long limit) {
            this.policy = policy;
            this.limit = limit;
        }

        @Override
        public boolean reserve(String lane, long n) {
            check(n > 0, "a reservation of " + n);
            asked++;
            boolean ok = policy == 1 || (policy == 3 && n <= limit) || (policy == 4 && asked % 2 == 0);
            if (ok) held += n;
            return ok;
        }

        @Override
        public void release(String lane, long n) {
            held -= n;
            check(n > 0 && held >= 0, "released " + n + ", held " + held);
        }
    }

    static void check(boolean ok, String what) {
        if (!ok) throw new AssertionError(what);
    }

    static final int[] OPS = {GuestLink.OP_PING, GuestLink.OP_PROBE, GuestLink.OP_THUMBNAIL, GuestLink.OP_METADATA,
            GuestLink.OP_HOOK, GuestLink.OP_FRAMES, GuestLink.OP_REGION};

    /** One planned call and its request's arguments. */
    static final class Call {
        int op;
        int arg0, arg1, arg2, arg3, arg4; // box, or region left, top, width, height, sample
        byte[] file = {(byte) 0xff, (byte) 0xd8, (byte) 0xff, 0x00, 1, 2, 3, 4};
        boolean viaSource; // the file sent from a Source in pieces, as a regular file is
        int failAt = -1; // the source fails at this byte (the caller's file shrank or a read failed)
    }

    /** The caller's file as a Source, failing at failAt when that is set. */
    static final class Src implements GuestLink.Source {
        final byte[] file;
        final int failAt;
        int at;

        Src(byte[] file, int failAt) {
            this.file = file;
            this.failAt = failAt;
        }

        @Override
        public long length() {
            return file.length;
        }

        @Override
        public void readFully(byte[] b, int off, int len, long deadline) throws IOException {
            if (failAt >= 0 && at + len > failAt) throw new IOException("the file shrank");
            System.arraycopy(file, at, b, off, len);
            at += len;
        }
    }

    static int boxSide(In in) {
        switch (in.u8() % 4) {
            case 0:
                return 1 + in.u8() % 8;
            case 1:
                return 1 + in.u8();
            case 2:
                return 1 + in.u16() % GuestLink.MAX_DIMENSION;
            default:
                return GuestLink.MAX_DIMENSION;
        }
    }

    static Call plan(In in) {
        Call c = new Call();
        int sel = in.u8();
        c.op = OPS[sel % OPS.length];
        boolean input = c.op != GuestLink.OP_PING && c.op != GuestLink.OP_HOOK;
        c.viaSource = input && sel >= 128;
        if (c.viaSource && (sel & 64) != 0) c.failAt = sel & 7;
        if (c.op == GuestLink.OP_REGION) {
            c.arg0 = in.u16();
            c.arg1 = in.u16();
            c.arg2 = 1 + in.u16() % 4096;
            c.arg3 = 1 + in.u16() % 4096;
            c.arg4 = 1 + in.u8() % GuestLink.MAX_REGION_SAMPLE;
            if (!GuestLink.regionArgsOk(c.arg0, c.arg1, c.arg2, c.arg3, c.arg4)) {
                c.arg0 = c.arg1 = 0;
                c.arg2 = c.arg3 = 64;
                c.arg4 = 1;
            }
        } else if (c.op == GuestLink.OP_HOOK) {
            c.arg0 = in.u8();
        } else {
            c.arg0 = boxSide(in);
            c.arg1 = boxSide(in);
        }
        return c;
    }

    // --- Replies in vm/proto.h's shape, from fuzzed fields --------------------------------------------------------

    static final class Out {
        final ByteArrayOutputStream b = new ByteArrayOutputStream();

        Out i32(int v) {
            b.write(v);
            b.write(v >>> 8);
            b.write(v >>> 16);
            b.write(v >>> 24);
            return this;
        }

        Out f32(float v) {
            return i32(Float.floatToRawIntBits(v));
        }

        Out bytes(byte[] x) {
            b.write(x, 0, x.length);
            return this;
        }

        int size() {
            return b.size();
        }
    }

    static int format(In in) {
        int c = in.u8();
        return c < 200 ? 1 + c % 10 : (c < 240 ? new int[] {0, 11, -1, 255}[c % 4] : in.i32());
    }

    /** A side that fits max, mostly small. */
    static int side(In in, int max) {
        int c = in.u8() % 8;
        if (c == 0) return max;
        if (c == 1) return Math.max(1, max - in.u8());
        if (c == 2) return 1 + in.u16() % Math.max(1, max);
        return 1 + in.u8() % Math.min(max, 64);
    }

    /** Premultiplied RGBA from a few bytes: zeros, opaque, random, or random with one colour above its alpha. */
    static byte[] pixels(In in, int n, boolean opaque) {
        byte[] p = new byte[n];
        int kind = in.u8() % 5;
        if (kind == 1) {
            java.util.Arrays.fill(p, (byte) 0xff);
        } else if (kind >= 2) {
            Random r = new Random(in.i32());
            for (int i = 0; i + 3 < n; i += 4) {
                int a = opaque ? 255 : r.nextInt(256);
                p[i] = (byte) r.nextInt(a + 1);
                p[i + 1] = (byte) r.nextInt(a + 1);
                p[i + 2] = (byte) r.nextInt(a + 1);
                p[i + 3] = (byte) a;
            }
            if (kind == 4 && n >= 4) {
                int px = (int) ((in.i32() & 0xffffffffL) % (n / 4));
                p[px * 4 + 3] = opaque ? (byte) 254 : 0;
                p[px * 4 + (in.u8() % 3)] = (byte) 0xff;
            }
        }
        if (opaque && kind == 0) {
            for (int i = 3; i < n; i += 4) p[i] = (byte) 0xff;
        }
        return p;
    }

    static final float[] GAIN = {1, 1, 1, 4, 4, 4, 1, 1, 1, 0, 0, 0, 0, 0, 0, 1, 4};
    static final float[] ODD = {Float.NaN, Float.POSITIVE_INFINITY, 0, -1, 1f / 65536, 1f / 70000, 65536, 70000, 16,
            16.5f, 1.5f, 0.5f};

    /** A metadata record (vm/proto.h struct Meta) from fuzzed fields, mostly sound. */
    static byte[] meta(In in, int format, int width, int height) {
        ByteBuffer m = ByteBuffer.allocate(GuestLink.META_BYTES).order(ByteOrder.LITTLE_ENDIAN);
        int c = in.u8();
        int flags = in.u8() & 15;
        if (c % 16 == 0) flags = in.i32();
        m.putInt(c % 32 == 1 ? in.i32() : GuestLink.META_MAGIC);
        m.putInt(c % 32 == 2 ? in.i32() : 1);
        m.putInt(flags);
        m.putInt(c % 32 == 3 ? format(in) : format);
        m.putInt(c % 32 == 4 ? in.i32() : width);
        m.putInt(height);
        int orientation = (flags & GuestLink.HAS_ORIENTATION) != 0 ? new int[] {0, 90, 180, 270, 45, -1}[in.u8() % 6] : -1;
        if (c % 32 == 5) orientation = in.i32();
        m.putInt(orientation);
        m.putInt(in.u8() % 5);
        long date = (flags & GuestLink.HAS_DATE) != 0 ? new long[] {0, 1700000000000L, -2208988800000L - 86400000L,
                253402300799999L + 86400000L, Long.MIN_VALUE, -2208988800000L - 86400001L}[in.u8() % 6] : -1;
        m.putLong(date);
        boolean gps = (flags & GuestLink.HAS_GPS) != 0;
        m.putInt(gps ? new int[] {0, 900000000, -900000000, 900000001, in.i32()}[in.u8() % 5] : (c % 32 == 6 ? 1 : 0));
        m.putInt(gps ? new int[] {0, 1800000000, -1800000000, -1800000001, in.i32()}[in.u8() % 5] : 0);
        text(m, in, GuestLink.TEXT_CHARS, "Holiday at the sea, 2026 (c) A. B.");
        for (int i = 0; i < 4; i++) text(m, in, GuestLink.NUMBER_CHARS, "1/250");
        for (int i = 0; i < 3; i++) text(m, in, GuestLink.ID_CHARS, "xmp.did:0123-abcd_EF.9");
        if (in.u8() % 16 == 0) m.put(GuestLink.META_BYTES - 1 - in.u8() % 208, (byte) (1 + in.u8() % 255));
        return m.array();
    }

    static void text(ByteBuffer m, In in, int cap, String sound) {
        byte[] f = new byte[cap];
        int c = in.u8();
        if (c < 128) {
            byte[] s = sound.getBytes(java.nio.charset.StandardCharsets.US_ASCII);
            System.arraycopy(s, 0, f, 0, Math.min(s.length, cap - 1));
        } else if (c < 160) {
            for (int i = 0; i < cap; i++) f[i] = (byte) ('0' + i % 10); // no terminating NUL
        } else if (c < 200) {
            int n = Math.min(cap - 1, in.u8());
            for (int i = 0; i < n; i++) f[i] = (byte) in.u8();
        } else {
            f[0] = 'a';
            f[2] = 'b'; // a byte after the padding started
        }
        m.put(f);
    }

    /** One reply to c, in vm/proto.h's shape with fuzzed fields. */
    static void reply(In in, Call c, Out o) {
        int form = in.u8();
        int status = GuestLink.OK;
        int fail = in.u8();
        if (fail < 40) {
            status = new int[] {GuestLink.UNSUPPORTED, GuestLink.INVALID, GuestLink.INTERNAL, GuestLink.BUSY,
                    GuestLink.BIG_LANE, 1, 7, -1, in.i32()}[fail % 9];
        }
        int format = 0, width = 0, height = 0, extra = 0, colour = 0;
        Out p = new Out();
        int end = GuestLink.OK;
        if (status == GuestLink.OK) {
            switch (c.op) {
                case GuestLink.OP_PING:
                    extra = in.u8() < 250 ? in.u8() : in.i32();
                    break;
                case GuestLink.OP_PROBE:
                    format = format(in);
                    width = side(in, GuestLink.MAX_DIMENSION);
                    height = side(in, GuestLink.MAX_DIMENSION);
                    extra = in.u8() % 3;
                    break;
                case GuestLink.OP_METADATA:
                    format = format(in);
                    width = side(in, GuestLink.MAX_DIMENSION);
                    height = side(in, GuestLink.MAX_DIMENSION);
                    p.bytes(meta(in, format, width, height));
                    break;
                case GuestLink.OP_HOOK:
                    format = GuestLink.FORMAT_PNG;
                    width = 1 + in.u8() % 2;
                    height = 1;
                    p.bytes(pixels(in, width * 4, false));
                    break;
                case GuestLink.OP_FRAMES: {
                    format = in.u8() < 240 ? (in.bit() ? GuestLink.FORMAT_GIF : GuestLink.FORMAT_WEBP) : format(in);
                    width = side(in, Math.min(c.arg0, 512));
                    height = side(in, Math.min(c.arg1, 512));
                    int count = in.u8() < 240 ? 1 + in.u8() % 6 : in.i32();
                    extra = count;
                    colour = in.u8() < 230 ? GuestLink.COLOR_SRGB : in.u8() % 3;
                    p.i32(in.u8() < 240 ? in.u16() : in.i32());
                    long frame = (long) width * height * 4;
                    for (int i = 0; i < Math.min(count, 64) && 4 + (i + 1) * (4 + frame) <= (34 << 20); i++) {
                        p.i32(in.u8() < 240 ? in.u16() : in.i32());
                        p.bytes(pixels(in, (int) frame, false));
                    }
                    break;
                }
                default: {
                    // Thumbnail and region: pixels, and for a thumbnail now and then a gain map.
                    format = format(in);
                    int rotation = 0;
                    boolean mirrored = false;
                    int maxW = c.arg0, maxH = c.arg1;
                    if (c.op == GuestLink.OP_REGION) {
                        maxW = GuestLink.regionOut(c.arg2, c.arg4);
                        maxH = GuestLink.regionOut(c.arg3, c.arg4);
                    } else {
                        rotation = new int[] {0, 0, 90, 180, 270, 45}[in.u8() % 6];
                        mirrored = in.u8() % 4 == 0;
                    }
                    boolean turned = rotation == 90 || rotation == 270;
                    width = side(in, Math.min(turned ? maxH : maxW, 2048));
                    height = side(in, Math.min(turned ? maxW : maxH, 2048));
                    extra = rotation | (mirrored ? GuestLink.MIRRORED : 0);
                    colour = in.u8() < 200 ? GuestLink.COLOR_SRGB : in.u8() % 3;
                    p.bytes(pixels(in, width * height * 4, false));
                    if (c.op == GuestLink.OP_THUMBNAIL && in.u8() < 64) {
                        int gw = in.u8() < 200 ? 1 + in.u8() % width : in.u16();
                        int gh = in.u8() < 200 ? 1 + in.u8() % height : in.u16();
                        p.i32(in.u8() < 250 ? GuestLink.GAIN_MAGIC : in.i32()).i32(gw).i32(gh);
                        int odd = in.u8();
                        for (int i = 0; i < GuestLink.GAIN_PARAMS; i++) {
                            p.f32(odd < 200 || odd % GuestLink.GAIN_PARAMS != i ? GAIN[i] : ODD[odd % ODD.length]);
                        }
                        if ((long) gw * gh <= (1 << 22)) p.bytes(pixels(in, Math.max(0, gw * gh * 4), true));
                    }
                    break;
                }
            }
            int e = in.u8();
            if (e < 24) end = new int[] {GuestLink.INVALID, GuestLink.INTERNAL, GuestLink.BUSY, GuestLink.BIG_LANE,
                    GuestLink.UNSUPPORTED, 1, 9, in.i32()}[e % 8];
        } else {
            end = in.u8() < 240 ? status : in.i32();
            if (in.u8() < 8) format = 1;
        }
        int payload = p.size();
        int[] header = {GuestLink.REPLY_MAGIC, status, format, width, height, extra, payload, colour};
        if ((form & 0x0f) == 0) header[in.u8() % 8] = in.u8() < 128 ? in.i32() : header[in.u8() % 8] + 1;
        if ((form & 0x30) == 0) {
            // A payload length that is not the payload's: the stream then holds as many bytes as the header says (up
            // to a cap), so only the length check decides.
            int declared = in.u8() < 128 ? in.i32() : payload + new int[] {1, -1, 4, -4, 80, 1 << 20}[in.u8() % 6];
            header[6] = declared;
            byte[] all = p.b.toByteArray();
            p = new Out();
            int n = (int) Math.min(Math.max(0L, declared & 0xffffffffL), 40 << 20);
            p.bytes(java.util.Arrays.copyOf(all, Math.min(n, all.length)));
            if (n > all.length) p.bytes(new byte[n - all.length]);
        }
        for (int h : header) o.i32(h);
        o.bytes(p.b.toByteArray());
        o.i32(in.u8() < 250 ? GuestLink.END_MAGIC : in.i32()).i32(end);
    }

    // --- The oracle --------------------------------------------------------------------------------------------

    static int le32(byte[] b, int at) {
        return (b[at] & 0xff) | (b[at + 1] & 0xff) << 8 | (b[at + 2] & 0xff) << 16 | (b[at + 3] & 0xff) << 24;
    }

    static boolean premultiplied(byte[] p) {
        for (int i = 0; i + 3 < p.length; i += 4) {
            int a = p[i + 3] & 0xff;
            if ((p[i] & 0xff) > a || (p[i + 1] & 0xff) > a || (p[i + 2] & 0xff) > a) return false;
        }
        return true;
    }

    static boolean gainParams(float[] p) {
        if (p == null || p.length != 17) return false;
        for (float v : p) if (Float.isNaN(v) || Float.isInfinite(v)) return false;
        for (int c = 0; c < 3; c++) {
            if (!(p[c] >= 1f / 65536 && p[c] <= p[3 + c] && p[3 + c] <= 65536)) return false;
            if (!(p[6 + c] > 0 && p[6 + c] <= 16)) return false;
            if (!(p[9 + c] >= 0 && p[9 + c] <= 1 && p[12 + c] >= 0 && p[12 + c] <= 1)) return false;
        }
        return p[15] >= 1 && p[15] <= p[16] && p[16] <= 65536;
    }

    static boolean ascii(String s, int max, String extra, boolean letters) {
        if (s == null || s.length() >= max) return false;
        for (char ch : s.toCharArray()) {
            boolean ok = letters ? (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9')
                    || extra.indexOf(ch) >= 0 : extra.isEmpty() ? ch >= 0x20 && ch <= 0x7e : extra.indexOf(ch) >= 0;
            if (!ok) return false;
        }
        return true;
    }

    /** The largest payload vm/proto.h allows for this op's checked header. */
    static long maxPayload(Call c, byte[] h) {
        long w = le32(h, 12) & 0xffffffffL, hh = le32(h, 16) & 0xffffffffL;
        switch (c.op) {
            case GuestLink.OP_THUMBNAIL:
                return 2 * w * hh * 4 + GuestLink.GAIN_BLOCK_BYTES;
            case GuestLink.OP_FRAMES:
                return GuestLink.MAX_FRAMES_BYTES;
            case GuestLink.OP_METADATA:
                return GuestLink.META_BYTES;
            case GuestLink.OP_REGION:
            case GuestLink.OP_HOOK:
                return w * hh * 4;
            default:
                return 0;
        }
    }

    /**
     * What an answer that keeps the link took from the stream: exactly one reply, header, payload as its header says
     * (within the op's largest), and a trailer whose status vm/proto.h allows.
     */
    static void checkConsumed(Call c, byte[] s, int from, int to, GuestLink.Answer a) {
        check(to - from >= GuestLink.HEADER_BYTES + GuestLink.END_BYTES, "a reply shorter than header and trailer");
        byte[] h = java.util.Arrays.copyOfRange(s, from, from + GuestLink.HEADER_BYTES);
        check(le32(h, 0) == GuestLink.REPLY_MAGIC, "a reply without its magic kept the link");
        long payload = le32(h, 24) & 0xffffffffL;
        check(to - from == GuestLink.HEADER_BYTES + payload + GuestLink.END_BYTES, "the reply's bytes: " + (to - from)
                + " for a payload of " + payload);
        int status = le32(h, 4);
        if (status == GuestLink.OK) {
            check(payload <= maxPayload(c, h), "a payload of " + payload + " above the op's largest kept the link");
        }
        check(le32(s, to - 8) == GuestLink.END_MAGIC, "a trailer without its magic kept the link");
        int end = le32(s, to - 4);
        if (status != GuestLink.OK) {
            check(end == status, "trailer " + end + " after status " + status);
        } else {
            check(end == GuestLink.OK || end == GuestLink.INVALID || end == GuestLink.INTERNAL || end == GuestLink.BUSY
                    || end == GuestLink.BIG_LANE, "trailer status " + end + " kept the link");
            // The trailer's verdict, or "try later" when the service had no memory for the pixels and read past them.
            check(a.status == end || a.noBudget && a.status == GuestLink.INTERNAL,
                    "answered " + a.status + " for trailer " + end);
        }
    }

    static void checkAnswer(Call c, GuestLink.Answer a, Budget budget) {
        check(a != null, "no answer");
        int st = a.status;
        check(st == GuestLink.OK || st == GuestLink.UNSUPPORTED || st == GuestLink.INVALID || st == GuestLink.INTERNAL
                || st == GuestLink.BUSY || st == GuestLink.BIG_LANE, "status " + st);
        check(a.reserved == 0 || (budget != null && a.pixels != null), "budget held without pixels");
        if (st != GuestLink.OK) {
            check(a.pixels == null && a.meta == null && a.gainPixels == null && a.durations == null, "values on " + st);
            check(a.format == 0 && a.width == 0 && a.height == 0, "a failure with a size");
            check(!a.noBudget || st == GuestLink.INTERNAL, "no budget as " + st);
            return;
        }
        check(a.colorSpace == GuestLink.COLOR_SRGB || a.colorSpace == GuestLink.COLOR_DISPLAY_P3, "colour space");
        boolean anyFormat = a.format >= GuestLink.FORMAT_JPEG && a.format <= GuestLink.FORMAT_WBMP;
        long px = (long) a.width * a.height;
        switch (c.op) {
            case GuestLink.OP_PING:
                check(a.format == 0 && a.width == 0 && a.height == 0 && a.extra >= 0 && a.extra <= 1024, "ping");
                break;
            case GuestLink.OP_PROBE:
                check(anyFormat && a.width >= 1 && a.height >= 1 && a.width <= 65535 && a.height <= 65535, "probe");
                check(a.extra == 0 || a.extra == 1 && (a.format == GuestLink.FORMAT_GIF || a.format == GuestLink.FORMAT_WEBP
                        || a.format == GuestLink.FORMAT_PNG || a.format == GuestLink.FORMAT_HEIF
                        || a.format == GuestLink.FORMAT_AVIF), "animated " + a.format);
                check(a.colorSpace == GuestLink.COLOR_SRGB, "probe colour space");
                break;
            case GuestLink.OP_METADATA: {
                GuestLink.Meta m = a.meta;
                check(m != null && anyFormat && a.width >= 1 && a.height >= 1 && a.width <= 65535 && a.height <= 65535,
                        "metadata");
                check(m.format == a.format && m.width == a.width && m.height == a.height, "record size");
                check(m.orientation == -1 || m.orientation == 0 || m.orientation == 90 || m.orientation == 180
                        || m.orientation == 270, "orientation " + m.orientation);
                check(m.dateTakenMillis == -1 ? !m.offsetKnown : m.dateTakenMillis >= -2208988800000L - 86400000L
                        && m.dateTakenMillis <= 253402300799999L + 86400000L, "date " + m.dateTakenMillis);
                boolean noLat = Double.isNaN(m.latitude), noLon = Double.isNaN(m.longitude);
                check(noLat == noLon && (noLat || Math.abs(m.latitude) <= 90 && Math.abs(m.longitude) <= 180), "position");
                check(ascii(m.description, 256, "", false), "description");
                for (String n : new String[] {m.exposureTime, m.fNumber, m.iso, m.sceneCaptureType}) {
                    check(ascii(n, 32, "0123456789./ ", false), "number " + n);
                }
                for (String n : new String[] {m.documentId, m.instanceId, m.originalDocumentId}) {
                    check(ascii(n, 128, ":.-_", true), "identifier " + n);
                }
                int sf = m.specialFormat;
                check(sf == 0 || sf == 1 && a.format == GuestLink.FORMAT_GIF || sf == 3 && a.format == GuestLink.FORMAT_WEBP
                        || sf == 2 && (a.format == GuestLink.FORMAT_JPEG || a.format == GuestLink.FORMAT_PNG
                        || a.format == GuestLink.FORMAT_WEBP || a.format == GuestLink.FORMAT_HEIF
                        || a.format == GuestLink.FORMAT_AVIF), "special format " + sf);
                check(a.colorSpace == GuestLink.COLOR_SRGB, "metadata colour space");
                break;
            }
            case GuestLink.OP_FRAMES: {
                check(a.format == GuestLink.FORMAT_GIF || a.format == GuestLink.FORMAT_WEBP, "frames format");
                check(a.width >= 1 && a.height >= 1 && a.width <= c.arg0 && a.height <= c.arg1, "frames size");
                int n = a.extra;
                check(n >= 1 && n <= 1024, "frame count " + n);
                check(4 + n * (4 + px * 4) <= GuestLink.MAX_FRAMES_BYTES, "frames above their byte cap");
                check(a.pixels != null && a.pixels.length == n * px * 4 && premultiplied(a.pixels), "frame pixels");
                check(a.durations != null && a.durations.length == n, "durations");
                for (int d : a.durations) check(d >= 0 && d <= 65535, "duration " + d);
                check(a.loops >= 0 && a.loops <= 65535, "loops " + a.loops);
                check(a.reserved == (budget != null ? 4 + n * (4 + px * 4) : 0), "budget held " + a.reserved);
                break;
            }
            default: {
                // Thumbnail, region, hook.
                check(px <= GuestLink.MAX_PIXELS && a.width >= 1 && a.height >= 1, "pixels " + px);
                check(a.pixels != null && a.pixels.length == px * 4 && premultiplied(a.pixels), "pixel bytes");
                check(a.extra == 0 || a.extra == 90 || a.extra == 180 || a.extra == 270, "rotation " + a.extra);
                long gain = 0;
                if (c.op == GuestLink.OP_THUMBNAIL) {
                    check(anyFormat, "format");
                    boolean turned = a.extra == 90 || a.extra == 270;
                    check(a.width <= (turned ? c.arg1 : c.arg0) && a.height <= (turned ? c.arg0 : c.arg1), "box");
                    if (a.gainPixels != null) {
                        check(a.gainWidth >= 1 && a.gainHeight >= 1 && a.gainWidth <= a.width && a.gainHeight <= a.height,
                                "gain map size");
                        check(a.gainPixels.length == (long) a.gainWidth * a.gainHeight * 4, "gain map bytes");
                        for (int i = 3; i < a.gainPixels.length; i += 4) check(a.gainPixels[i] == (byte) 255, "gain alpha");
                        check(gainParams(a.gainParams), "gain parameters");
                        gain = GuestLink.GAIN_BLOCK_BYTES + a.gainPixels.length;
                    } else {
                        check(a.gainWidth == 0 && a.gainHeight == 0 && a.gainParams == null, "gain fields without a map");
                    }
                } else if (c.op == GuestLink.OP_REGION) {
                    check(anyFormat && a.extra == 0 && !a.mirrored && a.gainPixels == null, "region");
                    check(a.width <= GuestLink.regionOut(c.arg2, c.arg4)
                            && a.height <= GuestLink.regionOut(c.arg3, c.arg4), "region size");
                } else {
                    check(a.width <= 2 && a.height == 1 && !a.mirrored, "hook");
                }
                check(!a.mirrored || c.op == GuestLink.OP_THUMBNAIL, "mirrored");
                check(a.reserved == (budget != null ? px * 4 + gain : 0), "budget held " + a.reserved);
                break;
            }
        }
    }

    static GuestLink.Answer call(GuestLink link, Call c) throws IOException {
        long t = Long.MAX_VALUE;
        if (c.viaSource) {
            Src src = new Src(c.file, c.failAt);
            if (c.op == GuestLink.OP_REGION) return link.region(src, c.arg0, c.arg1, c.arg2, c.arg3, c.arg4, t);
            boolean box = c.op == GuestLink.OP_THUMBNAIL || c.op == GuestLink.OP_FRAMES;
            return link.call(c.op, box ? c.arg0 : 0, box ? c.arg1 : 0, src, t);
        }
        switch (c.op) {
            case GuestLink.OP_PING:
                return link.ping(t);
            case GuestLink.OP_PROBE:
                return link.probe(c.file, c.file.length, t);
            case GuestLink.OP_THUMBNAIL:
                return link.thumbnail(c.file, c.file.length, c.arg0, c.arg1, t);
            case GuestLink.OP_METADATA:
                return link.metadata(c.file, c.file.length, t);
            case GuestLink.OP_HOOK:
                return link.hook(c.arg0, t);
            case GuestLink.OP_FRAMES:
                return link.frames(c.file, c.file.length, c.arg0, c.arg1, t);
            default:
                return link.region(c.file, c.file.length, c.arg0, c.arg1, c.arg2, c.arg3, c.arg4, t);
        }
    }

    /** The request the call sent: one header with its op and arguments, then the file. */
    static void checkRequest(Call c, byte[] r) {
        boolean input = c.op != GuestLink.OP_PING && c.op != GuestLink.OP_HOOK;
        int len = input ? c.file.length : 0;
        check(r.length == GuestLink.HEADER_BYTES + len, "request of " + r.length + " bytes");
        check(le32(r, 0) == GuestLink.REQUEST_MAGIC && le32(r, 4) == c.op && le32(r, 16) == len, "request header");
        if (c.op == GuestLink.OP_REGION) {
            check(le32(r, 8) == c.arg0 && le32(r, 12) == c.arg1 && le32(r, 20) == c.arg2 && le32(r, 24) == c.arg3
                    && le32(r, 28) == c.arg4, "region arguments");
        } else if (c.op == GuestLink.OP_THUMBNAIL || c.op == GuestLink.OP_FRAMES) {
            check(le32(r, 8) == c.arg0 && le32(r, 12) == c.arg1, "box");
        } else if (c.op == GuestLink.OP_HOOK) {
            check(le32(r, 8) == c.arg0, "hook number");
        } else {
            check(le32(r, 8) == 0 && le32(r, 12) == 0, "arguments of an op without any");
        }
    }

    public static void fuzz(byte[] data) {
        run(data);
    }

    /** Runs one input and answers how many calls got an OK answer (the replay test checks its seeds). */
    public static int run(byte[] data) {
        In in = new In(data);
        int mode = in.u8();
        boolean raw = (mode & 1) != 0;
        int drip = new int[] {Integer.MAX_VALUE, 1, 7, 4096}[(mode >> 1) & 3];
        int policy = (mode >> 3) & 7;
        // Policy 5: everything granted, and the reply callback the service frees the request's memory with.
        Budget budget = policy == 0 || policy > 5 ? null : new Budget(policy == 5 ? 1 : policy, (long) in.u16() << 8);
        int[] replied = {0};
        // Policy 6: no budget, and the call's deadline passes at a byte of the stream.
        int timeoutAt = policy == 6 ? in.u16() : Integer.MAX_VALUE;
        int calls = 1 + ((mode >> 6) % 3);
        Call[] plan = new Call[calls];
        for (int i = 0; i < calls; i++) plan[i] = plan(in);
        byte[] stream;
        if (raw) {
            stream = in.rest();
        } else {
            Out o = new Out();
            for (Call c : plan) reply(in, c, o);
            stream = o.b.toByteArray();
        }
        Mem ch = new Mem(stream, drip);
        ch.timeoutAt = timeoutAt;
        GuestLink link = new GuestLink(ch);
        if (policy == 5) {
            link.setBudget(budget, "fuzz", () -> replied[0]++);
        } else if (budget != null) {
            link.setBudget(budget, "fuzz");
        }
        int ok = 0;
        int answered = 0;
        for (Call c : plan) {
            int from = ch.at;
            int wrote = ch.requests.size();
            boolean wasBroken = link.isBroken();
            GuestLink.Answer a;
            try {
                a = call(link, c);
            } catch (GuestLink.SourceFailedException e) {
                // The caller's file failed while it was sent: not the VM's doing, the link is dropped all the same.
                check(c.failAt >= 0 && c.failAt < c.file.length, "a source that did not fail failed");
                check(link.isBroken() && ch.at == from, "a failed source left the link open or read a reply");
                check(budget == null || budget.held == 0, "budget leaked: " + (budget == null ? 0 : budget.held));
                continue;
            } catch (GuestLink.ProtocolException e) {
                check(link.isBroken(), "a protocol error left the link open");
                check(wasBroken || link.timedOut() == ch.threwDeadline, "timed out " + link.timedOut());
                ch.threwDeadline = false;
                check(budget == null || budget.held == 0, "budget leaked: " + (budget == null ? 0 : budget.held));
                if (wasBroken) check(ch.at == from && ch.requests.size() == wrote, "a broken link used again");
                continue;
            } catch (IllegalArgumentException | IOException e) {
                throw new AssertionError("the call ended in " + e, e);
            }
            check(!wasBroken, "an answer on a broken link");
            check(c.failAt < 0 || c.failAt >= c.file.length, "an answer after the source failed");
            answered++;
            check(!link.isBroken(), "an answer from a link it broke");
            checkRequest(c, java.util.Arrays.copyOfRange(ch.requests.toByteArray(), wrote, ch.requests.size()));
            checkAnswer(c, a, budget);
            checkConsumed(c, stream, from, ch.at, a);
            if (budget != null) {
                check(budget.held == a.reserved, "budget held " + budget.held + " for an answer of " + a.reserved);
                if (a.reserved > 0) budget.release("fuzz", a.reserved);
            }
            if (a.status == GuestLink.OK) ok++;
        }
        // The reply callback runs once, when the first reply's header arrived, never before.
        check(replied[0] <= 1 && (policy != 5 || answered == 0 || replied[0] == 1), "reply callback ran " + replied[0]);
        return ok;
    }
}
