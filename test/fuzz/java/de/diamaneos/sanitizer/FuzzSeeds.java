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
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/**
 * Seed inputs from vm/proto.h: sound replies of every op as the VM program writes them (GuestLinkFuzz, raw mode), and
 * sound answers of every kind for DecodeChecksFuzz. Each seed says how many calls it must get answered OK, and the
 * replay test checks that, so a change of the input format that leaves the seeds shallow fails there. The replies
 * the VM program itself sent for real images are recorded by ReplyRecorder.
 *
 * <p>{@code java ... de.diamaneos.sanitizer.FuzzSeeds CORPUS_DIR} writes them to guestlink/ and decodechecks/.
 */
public final class FuzzSeeds {
    private FuzzSeeds() {}

    /** A seed: its target folder, its name, the input, and the OK answers (or accepted values) it must get. */
    public static final class Seed {
        public final String target;
        public final String name;
        public final byte[] data;
        public final int ok;

        Seed(String target, String name, byte[] data, int ok) {
            this.target = target;
            this.name = name;
            this.data = data;
            this.ok = ok;
        }
    }

    static final class B {
        final ByteArrayOutputStream o = new ByteArrayOutputStream();

        B u8(int v) {
            o.write(v);
            return this;
        }

        B u16(int v) {
            return u8(v).u8(v >>> 8);
        }

        B i32(int v) {
            return u16(v).u16(v >>> 16);
        }

        B i64(long v) {
            return i32((int) v).i32((int) (v >>> 32));
        }

        B f32(float v) {
            return i32(Float.floatToRawIntBits(v));
        }

        B bytes(byte[] b) {
            o.write(b, 0, b.length);
            return this;
        }

        byte[] get() {
            return o.toByteArray();
        }
    }

    /** One reply as vm/proto.h has it: header, payload, trailer. */
    static byte[] reply(int status, int format, int w, int h, int extra, byte[] payload, int colour, int end) {
        return new B().i32(GuestLink.REPLY_MAGIC).i32(status).i32(format).i32(w).i32(h).i32(extra).i32(payload.length)
                .i32(colour).bytes(payload).i32(GuestLink.END_MAGIC).i32(end).get();
    }

    static byte[] pixels(int n, int alpha) {
        byte[] p = new byte[n * 4];
        for (int i = 0; i < n; i++) {
            p[i * 4] = (byte) (alpha / 2);
            p[i * 4 + 1] = (byte) (alpha / 3);
            p[i * 4 + 2] = (byte) alpha;
            p[i * 4 + 3] = (byte) alpha;
        }
        return p;
    }

    static byte[] meta(int format, int w, int h) {
        ByteBuffer m = ByteBuffer.allocate(GuestLink.META_BYTES).order(ByteOrder.LITTLE_ENDIAN);
        m.putInt(GuestLink.META_MAGIC).putInt(1).putInt(15).putInt(format).putInt(w).putInt(h).putInt(90).putInt(2);
        m.putLong(1_700_000_000_000L).putInt(525_200_000).putInt(134_050_000);
        put(m, "Harbour at dusk", GuestLink.TEXT_CHARS);
        put(m, "1/250", GuestLink.NUMBER_CHARS);
        put(m, "28/10", GuestLink.NUMBER_CHARS);
        put(m, "100", GuestLink.NUMBER_CHARS);
        put(m, "0", GuestLink.NUMBER_CHARS);
        put(m, "xmp.did:0a1b2c", GuestLink.ID_CHARS);
        put(m, "xmp.iid:3d4e5f", GuestLink.ID_CHARS);
        put(m, "", GuestLink.ID_CHARS);
        return m.array();
    }

    static void put(ByteBuffer m, String s, int cap) {
        byte[] f = new byte[cap];
        byte[] b = s.getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(b, 0, f, 0, b.length);
        m.put(f);
    }

    static final float[] GAIN = {1, 1, 1, 4, 4, 4, 1, 1, 1, 0.015625f, 0.015625f, 0.015625f, 0.015625f, 0.015625f,
            0.015625f, 1, 4};

    /** Raw mode, all bytes at once, the budget granting everything, `calls` calls; the plan bytes follow. */
    static B raw(int calls) {
        return new B().u8(1 | 1 << 3 | (calls - 1) << 6).u16(0xffff);
    }

    /** Plan bytes of a call with a box (thumbnail, frames, and the ops that ignore it). */
    static B box(B b, int op, int w, int h) {
        return b.u8(op).u8(2).u16(w - 1).u8(2).u16(h - 1);
    }

    public static List<Seed> guestLink() {
        List<Seed> v = new ArrayList<>();
        int ping = 0, probe = 1, thumb = 2, metadata = 3, hook = 4, frames = 5, region = 6;
        v.add(new Seed("guestlink", "seed-ping", box(raw(1), ping, 1, 1)
                .bytes(reply(0, 0, 0, 0, 8, new byte[0], 0, 0)).get(), 1));
        v.add(new Seed("guestlink", "seed-probe-gif", box(raw(1), probe, 1, 1)
                .bytes(reply(0, GuestLink.FORMAT_GIF, 640, 480, 1, new byte[0], 0, 0)).get(), 1));
        v.add(new Seed("guestlink", "seed-thumbnail", box(raw(1), thumb, 96, 96)
                .bytes(reply(0, GuestLink.FORMAT_JPEG, 48, 64, 90 | GuestLink.MIRRORED, pixels(48 * 64, 200), 1, 0))
                .get(), 1));
        B gain = new B().bytes(pixels(32 * 16, 255)).i32(GuestLink.GAIN_MAGIC).i32(8).i32(4);
        for (float f : GAIN) gain.f32(f);
        gain.bytes(pixels(8 * 4, 255));
        v.add(new Seed("guestlink", "seed-thumbnail-gainmap", box(raw(1), thumb, 32, 32)
                .bytes(reply(0, GuestLink.FORMAT_JPEG, 32, 16, 0, gain.get(), 0, 0)).get(), 1));
        v.add(new Seed("guestlink", "seed-region", raw(1).u8(region).u16(100).u16(50).u16(63).u16(31).u8(1)
                .bytes(reply(0, GuestLink.FORMAT_PNG, 32, 16, 0, pixels(32 * 16, 128), 0, 0)).get(), 1));
        B fr = new B().i32(0);
        for (int i = 0; i < 3; i++) fr.i32(100 * (i + 1)).bytes(pixels(8 * 8, 60 * i + 10));
        v.add(new Seed("guestlink", "seed-frames", box(raw(1), frames, 16, 16)
                .bytes(reply(0, GuestLink.FORMAT_GIF, 8, 8, 3, fr.get(), 0, 0)).get(), 1));
        v.add(new Seed("guestlink", "seed-metadata", box(raw(1), metadata, 1, 1)
                .bytes(reply(0, GuestLink.FORMAT_JPEG, 4000, 3000, 0, meta(GuestLink.FORMAT_JPEG, 4000, 3000), 0, 0))
                .get(), 1));
        v.add(new Seed("guestlink", "seed-hook", raw(1).u8(hook).u8(3)
                .bytes(reply(0, GuestLink.FORMAT_PNG, 2, 1, 0, pixels(2, 255), 0, 0)).get(), 1));
        v.add(new Seed("guestlink", "seed-failures", box(box(box(raw(3), probe, 1, 1), thumb, 64, 64), metadata, 1, 1)
                .bytes(reply(GuestLink.INVALID, 0, 0, 0, 0, new byte[0], 0, GuestLink.INVALID))
                .bytes(reply(GuestLink.BIG_LANE, 0, 0, 0, 0, new byte[0], 0, GuestLink.BIG_LANE))
                .bytes(reply(GuestLink.BUSY, 0, 0, 0, 0, new byte[0], 0, GuestLink.BUSY)).get(), 0));
        // A worker that failed after its header: zeros as long as promised, the verdict in the trailer.
        v.add(new Seed("guestlink", "seed-late-failure", box(box(raw(2), thumb, 16, 16), probe, 1, 1)
                .bytes(reply(0, GuestLink.FORMAT_WEBP, 16, 16, 0, new byte[16 * 16 * 4], 0, GuestLink.INTERNAL))
                .bytes(reply(0, GuestLink.FORMAT_WEBP, 16, 16, 0, new byte[0], 0, 0)).get(), 1));
        // Finding 1 (fixed): with the budget refused, GuestLink read past the pixels and kept the link whatever the
        // trailer said, and took any payload above the base and the gain block. Both must break the link now.
        B deny = new B().u8(1 | 2 << 3).u16(0);
        v.add(new Seed("guestlink", "finding-skipped-trailer-status", box(deny, thumb, 8, 8)
                .bytes(reply(0, GuestLink.FORMAT_JPEG, 4, 4, 0, pixels(16, 255), 0, 1)).get(), 0));
        byte[] big = new byte[3 * 4 * 4 * 4 + GuestLink.GAIN_BLOCK_BYTES];
        v.add(new Seed("guestlink", "finding-skipped-gain-payload", box(new B().u8(1 | 2 << 3).u16(0), thumb, 8, 8)
                .bytes(reply(0, GuestLink.FORMAT_JPEG, 4, 4, 0, big, 0, 0)).get(), 0));
        // A session: probe, thumbnail and metadata on one link.
        v.add(new Seed("guestlink", "seed-session", box(box(box(raw(3), probe, 1, 1), thumb, 64, 64), metadata, 1, 1)
                .bytes(reply(0, GuestLink.FORMAT_HEIF, 4032, 3024, 0, new byte[0], 0, 0))
                .bytes(reply(0, GuestLink.FORMAT_HEIF, 64, 48, 0, pixels(64 * 48, 255), 1, 0))
                .bytes(reply(0, GuestLink.FORMAT_HEIF, 4032, 3024, 0, meta(GuestLink.FORMAT_HEIF, 4032, 3024), 0, 0))
                .get(), 3));
        return v;
    }

    static B floats(B b, float[] f) {
        b.u8(f.length);
        for (float x : f) b.f32(x);
        return b;
    }

    static B str(B b, String s) {
        b.u8(s.length());
        for (char c : s.toCharArray()) b.u8(200).u16(c);
        return b;
    }

    public static List<Seed> decodeChecks() {
        List<Seed> v = new ArrayList<>();
        v.add(new Seed("decodechecks", "seed-info", new B().u8(0).i32(0).i32(4).i32(800).i32(600).u8(1).get(), 1));
        B t = new B().u8(1).i32(0).i32(640).i32(480).i32(102).i32(90).i64(77).i32(1).i32(320).i32(240).i32(204);
        floats(t, GAIN).u8(1).i32(480).i32(640);
        for (int i = 0; i < 100; i++) t.u8(0);
        v.add(new Seed("decodechecks", "seed-thumbnail-gainmap", t.get(), 1));
        B f = new B().u8(2).i32(0).i32(100).i32(80).i32(4).i32(0).u16(4);
        for (int i = 0; i < 4; i++) f.u8(0).u16(70);
        f.i32(0).i32(64).i64(5).i32(100).i32(100);
        for (int i = 0; i < 60; i++) f.u8(0);
        v.add(new Seed("decodechecks", "seed-frames", f.get(), 1));
        B m = new B().u8(3).i32(0).i32(1).i32(4000).i32(3000).i32(90).u8(128).u8(2).u8(1).u8(128).u8(1).u8(128).u8(2);
        str(m, "Harbour at dusk 日本 😀");
        str(m, "1/250");
        str(m, "28/10");
        str(m, "100");
        str(m, "0");
        str(m, "xmp.did:0a1b");
        str(m, "xmp.iid:2c3d");
        str(m, "");
        m.i32(2).u8(0);
        v.add(new Seed("decodechecks", "seed-metadata", m.get(), 1));
        v.add(new Seed("decodechecks", "seed-gain-params", floats(new B().u8(4), GAIN).get(), 1));
        return v;
    }

    public static List<Seed> all() {
        List<Seed> v = guestLink();
        v.addAll(decodeChecks());
        return v;
    }

    /** Runs a seed and answers how many OK answers (GuestLink) or accepted values (DecodeChecks) it got. */
    public static int run(Seed s) {
        return s.target.equals("guestlink") ? GuestLinkFuzz.run(s.data)
                : de.diamaneos.sanitizer.decode.DecodeChecksFuzz.run(s.data) ? 1 : 0;
    }

    public static void main(String[] args) throws Exception {
        Path out = Path.of(args[0]);
        for (Seed s : all()) {
            int got = run(s);
            if (got != s.ok) throw new AssertionError(s.target + "/" + s.name + ": " + got + " of " + s.ok);
            Files.createDirectories(out.resolve(s.target));
            Files.write(out.resolve(s.target).resolve(s.name), s.data);
            System.out.println(s.target + "/" + s.name + ": " + s.data.length + " bytes");
        }
    }
}
