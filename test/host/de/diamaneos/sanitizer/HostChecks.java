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

import java.io.IOException;
import java.io.InputStream;
import java.io.InterruptedIOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;

/**
 * Host checks of the decode service's Android side, without a phone: GuestLink against a hostile fuzzing server
 * that plays a broken or malicious VM over a local socket, the Scheduler, the ResultCache, and Decoder's decisions
 * (retries, strikes, budget) against a fake VM. Plain Java with two small stubs (test/host/stubs): run with any JDK. Prints one line per check and "DONE pass=N fail=M", exits 1 on any failure.
 *
 * <p>The fuzzing server sends scripted bad replies, random bytes, and mutations of valid replies (bit flips, cut
 * streams, changed length and size fields, slow drips). Every call must end in a ProtocolException or an answer
 * that meets every rule, within its deadline, with no other exception.
 */
public final class HostChecks {
    private static int sPass;
    private static int sFail;

    private static void pass(String what, String detail) {
        sPass++;
        System.out.println("PASS " + what + (detail.isEmpty() ? "" : ": " + detail));
    }

    private static void fail(String what, String detail) {
        sFail++;
        System.out.println("FAIL " + what + (detail.isEmpty() ? "" : ": " + detail));
    }

    // --- A GuestLink channel over a TCP socket on the loopback, with real deadlines --------------------------------

    static final class SocketChannel implements GuestLink.Channel {
        private final Socket mSocket;
        private final InputStream mIn;
        private final OutputStream mOut;

        SocketChannel(Socket s) throws IOException {
            mSocket = s;
            mIn = s.getInputStream();
            mOut = s.getOutputStream();
        }

        private static long now() {
            return System.nanoTime() / 1000000;
        }

        @Override
        public int read(byte[] b, int off, int len, long deadline) throws IOException {
            long left = deadline - now();
            if (left <= 0) throw new InterruptedIOException("deadline");
            mSocket.setSoTimeout((int) Math.max(1, left));
            try {
                int n = mIn.read(b, off, len);
                return Math.max(n, 0);
            } catch (SocketTimeoutException e) {
                throw new InterruptedIOException("deadline");
            }
        }

        @Override
        public void write(byte[] b, int off, int len, long deadline) throws IOException {
            if (deadline - now() <= 0) throw new InterruptedIOException("deadline");
            mOut.write(b, off, len);
            mOut.flush();
        }

        @Override
        public void close() throws IOException {
            mSocket.close();
        }
    }

    interface Script {
        void serve(InputStream in, OutputStream out) throws Exception;
    }

    private static void readRequest(InputStream in) throws IOException {
        byte[] h = new byte[GuestLink.HEADER_BYTES];
        int got = 0;
        while (got < h.length) {
            int k = in.read(h, got, h.length - got);
            if (k <= 0) return;
            got += k;
        }
        long len = ByteBuffer.wrap(h).order(ByteOrder.LITTLE_ENDIAN).getInt(16) & 0xffffffffL;
        while (len > 0) {
            long k = in.skip(len);
            if (k <= 0) return;
            len -= k;
        }
    }

    private static final InetAddress LOOPBACK = InetAddress.getLoopbackAddress();
    private static final long T0 = System.nanoTime();

    private static long now() {
        return System.nanoTime() / 1000000;
    }

    // How long the last stub call took, from the request to its answer or exception, without the scripted VM's own
    // tail (it may still sleep after the client gave up).
    static long sLastCallMs;

    /** One call against a scripted VM. Returns the answer, or the exception it threw. */
    static Object stub(Script script, int op, int maxW, int maxH, long deadlineMillis) throws Exception {
        try (ServerSocket server = new ServerSocket(0, 1, LOOPBACK)) {
            Thread vm = new Thread(() -> {
                try (Socket s = server.accept()) {
                    readRequest(s.getInputStream());
                    script.serve(s.getInputStream(), s.getOutputStream());
                    s.getOutputStream().flush();
                } catch (Exception ignored) {
                    // the client may close first
                }
            });
            vm.start();
            Socket client = new Socket(LOOPBACK, server.getLocalPort());
            GuestLink link = new GuestLink(new SocketChannel(client), false);
            long start = now();
            long deadline = start + deadlineMillis;
            byte[] file = {(byte) 0xff, (byte) 0xd8, (byte) 0xff, 0};
            Object result;
            try {
                switch (op) {
                    case GuestLink.OP_THUMBNAIL: result = link.thumbnail(file, file.length, maxW, maxH, deadline);
                        break;
                    case GuestLink.OP_FRAMES: result = link.frames(file, file.length, maxW, maxH, deadline); break;
                    default: result = link.probe(file, file.length, deadline); break;
                }
            } catch (IOException e) {
                result = e;
            } catch (RuntimeException e) {
                result = e; // a failure of the checks themselves: reported as unexpected
            }
            sLastCallMs = now() - start;
            link.close();
            vm.interrupt();
            vm.join(5000);
            return result;
        }
    }

    static byte[] reply(int magic, int status, int format, int w, int h, int extra, int payload) {
        return reply(magic, status, format, w, h, extra, payload, 0);
    }

    static byte[] reply(int magic, int status, int format, int w, int h, int extra, int payload, int colorSpace) {
        return ByteBuffer.allocate(32).order(ByteOrder.LITTLE_ENDIAN).putInt(magic).putInt(status).putInt(format)
                .putInt(w).putInt(h).putInt(extra).putInt(payload).putInt(colorSpace).array();
    }

    // A gain block as the VM sends it (vm/proto.h kGainBlockBytes).
    static byte[] gainBlock(int w, int h, float[] params) {
        ByteBuffer b = ByteBuffer.allocate(GuestLink.GAIN_BLOCK_BYTES).order(ByteOrder.LITTLE_ENDIAN);
        b.putInt(GuestLink.GAIN_MAGIC).putInt(w).putInt(h);
        for (float v : params) b.putFloat(v);
        return b.array();
    }

    // Sound parameters: ratios 1 to 4, gamma 1, epsilons 1/64, display ratios 1 and 4.
    static float[] gainParams() {
        float[] p = new float[GuestLink.GAIN_PARAMS];
        for (int c = 0; c < 3; c++) {
            p[c] = 1f;
            p[3 + c] = 4f;
            p[6 + c] = 1f;
            p[9 + c] = 1f / 64;
            p[12 + c] = 1f / 64;
        }
        p[15] = 1f;
        p[16] = 4f;
        return p;
    }

    static byte[] end(int status) {
        return ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putInt(GuestLink.END_MAGIC).putInt(status)
                .array();
    }

    static byte[] cat(byte[]... parts) {
        int n = 0;
        for (byte[] p : parts) n += p.length;
        ByteBuffer b = ByteBuffer.allocate(n);
        for (byte[] p : parts) b.put(p);
        return b.array();
    }

    /** Every rule an accepted answer must meet. Null when it does, else what it broke. */
    static String broken(Object r, int op, int maxW, int maxH) {
        if (!(r instanceof GuestLink.Answer)) return null;
        GuestLink.Answer a = (GuestLink.Answer) r;
        if (a.status != GuestLink.OK) {
            boolean clean = a.status == GuestLink.UNSUPPORTED || a.status == GuestLink.INVALID
                    || a.status == GuestLink.INTERNAL || a.status == GuestLink.BUSY;
            return clean && a.pixels == null ? null : "bad failure answer " + a.status;
        }
        if (a.format < GuestLink.FORMAT_JPEG || a.format > GuestLink.FORMAT_WBMP) return "format";
        if (op == GuestLink.OP_FRAMES) {
            if (a.format != GuestLink.FORMAT_GIF && a.format != GuestLink.FORMAT_WEBP
                    && a.format != GuestLink.FORMAT_HEIF && a.format != GuestLink.FORMAT_AVIF) return "frames format";
            if (a.width < 1 || a.height < 1 || a.width > maxW || a.height > maxH) return "size";
            if (a.extra < 1 || a.extra > GuestLink.MAX_FRAMES || a.durations == null || a.durations.length != a.extra) {
                return "frame count";
            }
            if (a.pixels == null || a.pixels.length != (long) a.extra * a.width * a.height * 4) return "pixel length";
            if (a.pixels.length > GuestLink.MAX_FRAMES_BYTES) return "too many bytes";
            for (int d : a.durations) if (d < 0 || d > GuestLink.MAX_FRAME_MILLIS) return "duration";
            for (int i = 0; i < a.pixels.length; i += 4) {
                int al = a.pixels[i + 3] & 0xff;
                for (int c = 0; c < 3; c++) if ((a.pixels[i + c] & 0xff) > al) return "colour above alpha";
            }
            return null;
        }
        if (op == GuestLink.OP_THUMBNAIL) {
            boolean turned = a.extra == 90 || a.extra == 270;
            if (a.extra != 0 && a.extra != 180 && !turned) return "rotation";
            int bw = turned ? maxH : maxW, bh = turned ? maxW : maxH;
            if (a.width < 1 || a.height < 1 || a.width > bw || a.height > bh) return "size";
            if (a.pixels == null || a.pixels.length != a.width * a.height * 4) return "pixel length";
            for (int i = 0; i < a.pixels.length; i += 4) {
                int al = a.pixels[i + 3] & 0xff;
                for (int c = 0; c < 3; c++) if ((a.pixels[i + c] & 0xff) > al) return "colour above alpha";
            }
        } else {
            if (a.extra != 0 && !(a.extra == 1 && GuestLink.mayBeAnimated(a.format))) {
                return "animated";
            }
        }
        return null;
    }

    static void expectRefused(String what, Script s, int op) throws Exception {
        Object r = stub(s, op, 2, 1, 2000);
        long ms = sLastCallMs;
        if (r instanceof GuestLink.ProtocolException && ms < 2200) {
            pass("stub " + what, ((Exception) r).getMessage() + ", " + ms + " ms");
        } else {
            fail("stub " + what, r + ", " + ms + " ms");
        }
    }

    static void linkChecks() throws Exception {
        vmImageChecks();
        int R = GuestLink.REPLY_MAGIC;
        byte[] px = {1, 2, 3, 4, 5, 6, 7, 8};
        Object ok = stub((in, out) -> out.write(cat(reply(R, 0, 1, 2, 1, 0, 8), px, end(0))),
                GuestLink.OP_THUMBNAIL, 2, 1, 2000);
        if (ok instanceof GuestLink.Answer && broken(ok, GuestLink.OP_THUMBNAIL, 2, 1) == null
                && ((GuestLink.Answer) ok).pixels.length == 8) {
            pass("control thumbnail", "");
        } else {
            fail("control thumbnail", String.valueOf(ok));
        }
        // Named colour tags are retained on successful image replies and rejected everywhere else.
        Object p3 = stub((in, out) -> out.write(cat(reply(R, 0, 1, 2, 1, 0, 8, GuestLink.COLOR_DISPLAY_P3), px,
                end(0))), GuestLink.OP_THUMBNAIL, 2, 1, 2000);
        if (p3 instanceof GuestLink.Answer && ((GuestLink.Answer) p3).colorSpace == GuestLink.COLOR_DISPLAY_P3) {
            pass("stub thumbnail in Display P3", "");
        } else {
            fail("stub thumbnail in Display P3", String.valueOf(p3));
        }
        for (int tag = GuestLink.COLOR_SRGB; tag <= GuestLink.COLOR_LINEAR_SRGB; tag++) {
            final int color = tag;
            Object image = stub((in, out) -> out.write(cat(reply(R, 0, 1, 2, 1, 0, 8, color), px, end(0))),
                    GuestLink.OP_THUMBNAIL, 2, 1, 2000);
            if (image instanceof GuestLink.Answer && ((GuestLink.Answer) image).colorSpace == color) {
                pass("named thumbnail colour " + color, "");
            } else fail("named thumbnail colour " + color, String.valueOf(image));
            Object probe = stub((in, out) -> out.write(cat(reply(R, 0, 1, 2, 1, 0, 0, color), end(0))),
                    GuestLink.OP_PROBE, 0, 0, 2000);
            if (probe instanceof GuestLink.Answer && ((GuestLink.Answer) probe).colorSpace == color) {
                pass("named probe colour " + color, "");
            } else fail("named probe colour " + color, String.valueOf(probe));
        }
        expectRefused("unknown probe colour", (in, out) -> out.write(cat(reply(R, 0, 1, 2, 1, 0, 0, 9), end(0))),
                GuestLink.OP_PROBE);
        expectRefused("negative probe colour", (in, out) -> out.write(cat(reply(R, 0, 1, 2, 1, 0, 0, -1), end(0))),
                GuestLink.OP_PROBE);
        expectRefused("unknown colour space", (in, out) -> out.write(cat(reply(R, 0, 1, 2, 1, 0, 8, 9), px, end(0))),
                GuestLink.OP_THUMBNAIL);
        expectRefused("colour space on a failure", (in, out) -> out.write(cat(reply(R, 3, 0, 0, 0, 0, 0, 1),
                end(3))), GuestLink.OP_THUMBNAIL);
        // Ultra HDR: a 2x1 thumbnail with a 1x1 gain map, its block checked before its pixels.
        Object gm = stub((in, out) -> out.write(cat(reply(R, 0, 1, 2, 1, 0, 8 + GuestLink.GAIN_BLOCK_BYTES + 4), px,
                gainBlock(1, 1, gainParams()), new byte[] {9, 9, 9, (byte) 255}, end(0))), GuestLink.OP_THUMBNAIL, 2, 1,
                2000);
        if (gm instanceof GuestLink.Answer && ((GuestLink.Answer) gm).gainWidth == 1
                && ((GuestLink.Answer) gm).gainPixels.length == 4 && ((GuestLink.Answer) gm).gainParams[3] == 4f) {
            pass("stub thumbnail with a gain map", "");
        } else {
            fail("stub thumbnail with a gain map", String.valueOf(gm));
        }
        byte[] opaqueGain = {9, 9, 9, (byte) 255};
        int gainPayload = 8 + GuestLink.GAIN_BLOCK_BYTES + 4;
        byte[] badMagic = gainBlock(1, 1, gainParams());
        badMagic[0] = 'X';
        expectRefused("gain block without its magic", (in, out) -> out.write(cat(reply(R, 0, 1, 2, 1, 0, gainPayload),
                px, badMagic, opaqueGain, end(0))), GuestLink.OP_THUMBNAIL);
        expectRefused("gain map taller than the image", (in, out) -> out.write(cat(reply(R, 0, 1, 2, 1, 0,
                8 + GuestLink.GAIN_BLOCK_BYTES + 8), px, gainBlock(1, 2, gainParams()), opaqueGain, opaqueGain,
                end(0))), GuestLink.OP_THUMBNAIL);
        expectRefused("gain map of the wrong length", (in, out) -> out.write(cat(reply(R, 0, 1, 2, 1, 0,
                8 + GuestLink.GAIN_BLOCK_BYTES + 8), px, gainBlock(1, 1, gainParams()), opaqueGain, opaqueGain,
                end(0))), GuestLink.OP_THUMBNAIL);
        float[] upside = gainParams();
        upside[0] = 8f; // ratio min above ratio max
        expectRefused("gain map parameters out of range", (in, out) -> out.write(cat(reply(R, 0, 1, 2, 1, 0,
                gainPayload), px, gainBlock(1, 1, upside), opaqueGain, end(0))), GuestLink.OP_THUMBNAIL);
        float[] nan = gainParams();
        nan[7] = Float.NaN;
        expectRefused("gain map parameter not a number", (in, out) -> out.write(cat(reply(R, 0, 1, 2, 1, 0,
                gainPayload), px, gainBlock(1, 1, nan), opaqueGain, end(0))), GuestLink.OP_THUMBNAIL);
        expectRefused("gain map not opaque", (in, out) -> out.write(cat(reply(R, 0, 1, 2, 1, 0, gainPayload), px,
                gainBlock(1, 1, gainParams()), new byte[] {9, 9, 9, 8}, end(0))), GuestLink.OP_THUMBNAIL);
        // A worker that failed before or during its gain block: the broker kept the promised length with zeros and
        // the trailer has the verdict. The rest is read past unseen and the verdict answered. Zeros with an OK trailer
        // break the link.
        for (int verdict : new int[] {GuestLink.INVALID, GuestLink.INTERNAL, GuestLink.BUSY}) {
            Object late = stub((in, out) -> out.write(cat(reply(R, 0, 1, 2, 1, 0, gainPayload), new byte[8],
                    new byte[GuestLink.GAIN_BLOCK_BYTES + 4], end(verdict))), GuestLink.OP_THUMBNAIL, 2, 1, 2000);
            if (late instanceof GuestLink.Answer && ((GuestLink.Answer) late).status == verdict
                    && ((GuestLink.Answer) late).pixels == null) {
                pass("stub late failure in the gain block, trailer " + verdict, "");
            } else {
                fail("stub late failure in the gain block, trailer " + verdict, String.valueOf(late));
            }
        }
        expectRefused("zeros for a gain block with an OK trailer", (in, out) -> out.write(cat(reply(R, 0, 1, 2, 1, 0,
                gainPayload), new byte[8], new byte[GuestLink.GAIN_BLOCK_BYTES + 4], end(0))), GuestLink.OP_THUMBNAIL);
        // Frames: two 1x1 frames with their times and a loop count, checked like a thumbnail's pixels.
        byte[] two = ByteBuffer.allocate(4 + 2 * 8).order(ByteOrder.LITTLE_ENDIAN).putInt(3).putInt(100)
                .put(new byte[] {1, 2, 3, 4}).putInt(40).put(new byte[] {5, 6, 7, 8}).array();
        Object fr = stub((in, out) -> out.write(cat(reply(R, 0, GuestLink.FORMAT_GIF, 1, 1, 2, two.length), two,
                end(0))), GuestLink.OP_FRAMES, 2, 1, 2000);
        if (fr instanceof GuestLink.Answer && ((GuestLink.Answer) fr).loops == 3
                && java.util.Arrays.equals(((GuestLink.Answer) fr).durations, new int[] {100, 40})
                && broken(fr, GuestLink.OP_FRAMES, 2, 1) == null) {
            pass("stub frames", "");
        } else {
            fail("stub frames", String.valueOf(fr));
        }
        for (int encoded : new int[] {0, 10, 19, 655350, GuestLink.MAX_FRAME_MILLIS}) {
            byte[] timed = two.clone();
            ByteBuffer.wrap(timed).order(ByteOrder.LITTLE_ENDIAN).putInt(4, encoded);
            Object value = stub((in, out) -> out.write(cat(reply(R, 0, GuestLink.FORMAT_GIF, 1, 1,
                    2, timed.length), timed, end(0))), GuestLink.OP_FRAMES, 2, 1, 2000);
            if (value instanceof GuestLink.Answer && ((GuestLink.Answer) value).durations[0] == encoded
                    && broken(value, GuestLink.OP_FRAMES, 2, 1) == null) {
                pass("encoded frame duration " + encoded, "");
            } else {
                fail("encoded frame duration " + encoded, String.valueOf(value));
            }
        }
        for (int format : new int[] {GuestLink.FORMAT_HEIF, GuestLink.FORMAT_AVIF}) {
            Object value = stub((in, out) -> out.write(cat(reply(R, 0, format, 1, 1,
                    2, two.length), two, end(0))), GuestLink.OP_FRAMES, 2, 1, 2000);
            if (value instanceof GuestLink.Answer && ((GuestLink.Answer) value).format == format
                    && broken(value, GuestLink.OP_FRAMES, 2, 1) == null) {
                pass("sequence frame format " + format, "");
            } else {
                fail("sequence frame format " + format, String.valueOf(value));
            }
        }
        byte[] slow = two.clone();
        ByteBuffer.wrap(slow).order(ByteOrder.LITTLE_ENDIAN).putInt(4, GuestLink.MAX_FRAME_MILLIS + 1);
        expectRefused("frame longer than the limit", (in, out) -> out.write(cat(reply(R, 0, GuestLink.FORMAT_GIF, 1, 1,
                2, slow.length), slow, end(0))), GuestLink.OP_FRAMES);
        expectRefused("frames of the wrong length", (in, out) -> out.write(cat(reply(R, 0, GuestLink.FORMAT_GIF, 1, 1,
                3, two.length), two, end(0))), GuestLink.OP_FRAMES);
        expectRefused("frames of a JPEG", (in, out) -> out.write(cat(reply(R, 0, GuestLink.FORMAT_JPEG, 1, 1, 2,
                two.length), two, end(0))), GuestLink.OP_FRAMES);
        byte[] above = two.clone();
        above[8] = 9; // red 9 over alpha 4
        expectRefused("frame colour above alpha", (in, out) -> out.write(cat(reply(R, 0, GuestLink.FORMAT_GIF, 1, 1,
                2, above.length), above, end(0))), GuestLink.OP_FRAMES);
        Object late = stub((in, out) -> out.write(cat(reply(R, 0, 1, 2, 1, 0, 8), new byte[8], end(3))),
                GuestLink.OP_THUMBNAIL, 2, 1, 2000);
        if (late instanceof GuestLink.Answer && ((GuestLink.Answer) late).status == GuestLink.INVALID) {
            pass("late failure is a clean INVALID", "");
        } else {
            fail("late failure is a clean INVALID", String.valueOf(late));
        }
        Object turned = stub((in, out) -> out.write(cat(reply(R, 0, 1, 1, 2, 90, 8), px, end(0))),
                GuestLink.OP_THUMBNAIL, 2, 1, 2000);
        if (turned instanceof GuestLink.Answer && ((GuestLink.Answer) turned).status == GuestLink.OK) {
            pass("turned box accepted", "");
        } else {
            fail("turned box accepted", String.valueOf(turned));
        }
        expectRefused("wrong magic", (in, out) -> out.write(cat(reply(0x41414141, 0, 1, 2, 1, 0, 8), px, end(0))),
                GuestLink.OP_THUMBNAIL);
        expectRefused("larger than asked", (in, out) -> out.write(cat(reply(R, 0, 1, 3, 1, 0, 12), new byte[12],
                end(0))), GuestLink.OP_THUMBNAIL);
        expectRefused("turned box unturned size", (in, out) -> out.write(cat(reply(R, 0, 1, 2, 1, 90, 8), px,
                end(0))), GuestLink.OP_THUMBNAIL);
        expectRefused("length not w*h*4", (in, out) -> out.write(cat(reply(R, 0, 1, 2, 1, 0, 12), new byte[12],
                end(0))), GuestLink.OP_THUMBNAIL);
        expectRefused("huge length", (in, out) -> out.write(reply(R, 0, 1, 2, 1, 0, Integer.MAX_VALUE)),
                GuestLink.OP_THUMBNAIL);
        expectRefused("negative size", (in, out) -> out.write(cat(reply(R, 0, 1, -1, 1, 0, -4), end(0))),
                GuestLink.OP_THUMBNAIL);
        expectRefused("colour above alpha", (in, out) -> out.write(cat(reply(R, 0, 1, 2, 1, 0, 8),
                new byte[] {9, 0, 0, 1, 0, 0, 0, 0}, end(0))), GuestLink.OP_THUMBNAIL);
        expectRefused("rotation 45", (in, out) -> out.write(cat(reply(R, 0, 1, 2, 1, 45, 8), px, end(0))),
                GuestLink.OP_THUMBNAIL);
        expectRefused("no trailer", (in, out) -> out.write(cat(reply(R, 0, 1, 2, 1, 0, 8), px)),
                GuestLink.OP_THUMBNAIL);
        expectRefused("unknown trailer status 9", (in, out) -> out.write(cat(reply(R, 0, 1, 2, 1, 0, 8), px, end(9))),
                GuestLink.OP_THUMBNAIL);
        expectRefused("cut pixels", (in, out) -> out.write(cat(reply(R, 0, 1, 2, 1, 0, 8), new byte[5])),
                GuestLink.OP_THUMBNAIL);
        expectRefused("slow drip", (in, out) -> {
            for (byte b : cat(reply(R, 0, 1, 2, 1, 0, 8), px, end(0))) {
                out.write(b);
                out.flush();
                Thread.sleep(400);
            }
        }, GuestLink.OP_THUMBNAIL);
        expectRefused("silent VM", (in, out) -> Thread.sleep(4000), GuestLink.OP_THUMBNAIL);
        expectRefused("unknown status", (in, out) -> out.write(cat(reply(R, 9, 0, 0, 0, 0, 0), end(9))),
                GuestLink.OP_PROBE);
        expectRefused("failure with values", (in, out) -> out.write(cat(reply(R, 3, 1, 5, 5, 0, 0), end(3))),
                GuestLink.OP_PROBE);
        expectRefused("animated JPEG", (in, out) -> out.write(cat(reply(R, 0, 1, 5, 5, 1, 0), end(0))),
                GuestLink.OP_PROBE);
        expectRefused("format 11", (in, out) -> out.write(cat(reply(R, 0, 11, 5, 5, 0, 0), end(0))),
                GuestLink.OP_PROBE);
        expectRefused("animated BMP", (in, out) -> out.write(cat(reply(R, 0, 5, 5, 5, 1, 0), end(0))),
                GuestLink.OP_PROBE);
        streamChecks();
        mountChecks();
        // The new formats' answers are accepted: an animated GIF's probe.
        Object gif = stub((in, out) -> out.write(cat(reply(R, 0, 3, 5, 4, 1, 0), end(0))), GuestLink.OP_PROBE, 0, 0,
                2000);
        if (gif instanceof GuestLink.Answer && ((GuestLink.Answer) gif).extra == 1) {
            pass("animated GIF probe accepted", "");
        } else {
            fail("animated GIF probe accepted", String.valueOf(gif));
        }
    }

    // The VM manager's label rule for a protected VM's kernel files (virtmgr's own test cases, and the label of the
    // copy in app data an earlier version made, which the phone refused).
    static void vmImageChecks() {
        Object[][] cases = {
            {"u:object_r:system_file:s0", true},
            {"u:object_r:shell_data_file:s0", true},
            {"u:object_r:apk_data_file:s0", true},
            {"u:object_r:app_data_file:s0", false},
            {"u:object_r:app_data_file:s0:c512,c768", false},
            {"u:object_r:privapp_data_file:s0:c512,c768", false},
            {"invalid", false},
            {"user:role:apk_data_file:severity:categories", true},
            {"user:role:apk_data_file:severity:categories:extraneous", false},
            {"u:object_r:vendor_unknowable:s0", false},
        };
        int bad = 0;
        for (Object[] c : cases) {
            if (VmImages.virtmgrAllows((String) c[0]) != (Boolean) c[1]) bad++;
        }
        // The product takes system_file alone, the self-test also shell_data_file.
        if (!VmImages.labelAllowed("u:object_r:system_file:s0", false)) bad++;
        if (VmImages.labelAllowed("u:object_r:shell_data_file:s0", false)) bad++;
        if (VmImages.labelAllowed("u:object_r:apk_data_file:s0", false)) bad++;
        if (!VmImages.labelAllowed("u:object_r:shell_data_file:s0", true)) bad++;
        if (VmImages.labelAllowed("u:object_r:app_data_file:s0:c512,c768", true)) bad++;
        if (bad == 0) pass("VM image labels as the VM manager takes them", cases.length + " labels");
        else fail("VM image labels as the VM manager takes them", bad + " wrong");
    }

    // A file sent from a source arrives whole, in order, and a source that ends early drops the link.
    static void streamChecks() throws Exception {
        int R = GuestLink.REPLY_MAGIC;
        byte[] big = new byte[3 * 64 * 1024 + 12345];
        new Random(7).nextBytes(big);
        try (ServerSocket server = new ServerSocket(0, 1, LOOPBACK)) {
            byte[][] seen = {null};
            Thread vm = new Thread(() -> {
                try (Socket s = server.accept()) {
                    java.io.DataInputStream in = new java.io.DataInputStream(s.getInputStream());
                    byte[] h = new byte[GuestLink.HEADER_BYTES];
                    in.readFully(h);
                    int len = ByteBuffer.wrap(h).order(ByteOrder.LITTLE_ENDIAN).getInt(16);
                    byte[] body = new byte[len];
                    in.readFully(body);
                    seen[0] = body;
                    s.getOutputStream().write(cat(reply(R, 0, 1, 2, 1, 0, 8), new byte[] {1, 2, 3, 4, 5, 6, 7, 8},
                            end(0)));
                } catch (Exception ignored) {
                    // the check below reports it
                }
            });
            vm.start();
            GuestLink link = new GuestLink(new SocketChannel(new Socket(LOOPBACK, server.getLocalPort())), false);
            GuestLink.Answer a = link.call(GuestLink.OP_THUMBNAIL, 2, 1, GuestLink.source(big, big.length),
                    now() + 5000);
            vm.join(5000);
            link.close();
            if (a.status == 0 && java.util.Arrays.equals(seen[0], big)) {
                pass("streamed source arrives whole", big.length + " bytes in pieces");
            } else {
                fail("streamed source arrives whole", show(a));
            }
        }
        GuestLink.Source broken = new GuestLink.Source() {
            int mCalls;

            @Override public long length() {
                return 200000;
            }

            @Override public void readFully(byte[] b, int off, int len, long deadline) throws IOException {
                if (++mCalls > 1) throw new IOException("file ended early");
            }
        };
        try (ServerSocket server = new ServerSocket(0, 1, LOOPBACK)) {
            Thread vm = new Thread(() -> {
                try (Socket s = server.accept()) {
                    s.getInputStream().readAllBytes();
                } catch (Exception ignored) {
                    // the client goes away
                }
            });
            vm.start();
            GuestLink link = new GuestLink(new SocketChannel(new Socket(LOOPBACK, server.getLocalPort())), false);
            Object r;
            try {
                r = link.call(GuestLink.OP_THUMBNAIL, 2, 1, broken, now() + 3000);
            } catch (IOException e) {
                r = e;
            }
            boolean dropped;
            try {
                link.ping(now() + 1000);
                dropped = false;
            } catch (IOException e) {
                dropped = true;
            }
            link.close();
            vm.join(5000);
            // A failure of the caller's file, told apart from a broken VM: the connection is closed, nothing more.
            if (r instanceof GuestLink.SourceFailedException && dropped) {
                pass("source ending early is a source failure and drops the connection", String.valueOf(r));
            } else {
                fail("source ending early is a source failure and drops the connection", r + " dropped " + dropped);
            }
        }
    }

    // Which files the service may stream: only those whose own device the mount table names as local, every mount
    // of it local. Unknown devices, FUSE, vfat and mixed devices are not streamed.
    /**
     * Who may call: on a user build exactly the production callers, the client tests and the self-test on a
     * debuggable build only.
     */
    static void callerChecks() {
        String[] user = Callers.allowed(false);
        check("callers: a user build has exactly the production callers",
                java.util.Arrays.equals(user, new String[] {"com.android.providers.media.module", "com.android.systemui",
                        "com.android.launcher3"}),
                java.util.Arrays.toString(user));
        String[] debug = Callers.allowed(true);
        check("callers: a debuggable build adds the client tests and the self-test and nothing else",
                java.util.Arrays.equals(debug, new String[] {"com.android.providers.media.module", "com.android.systemui",
                        "com.android.launcher3", "de.diamaneos.decode.client.tests", "de.diamaneos.sanitizer.test"}),
                java.util.Arrays.toString(debug));
        user[0] = "changed";
        check("callers: the list handed out is a copy", Callers.allowed(false)[0].equals("com.android.providers.media.module")
                && Callers.PRODUCTION[0].equals("com.android.providers.media.module"), Callers.allowed(false)[0]);
    }

    static void mountChecks() {
        String mi = String.join("\n",
                "1 0 254:0 / / ro,relatime - erofs /dev/block/dm-0 ro",
                "40 1 254:50 / /data rw,nosuid,nodev - f2fs /dev/block/dm-50 rw",
                "90 40 0:44 / /storage/emulated rw,nosuid,nodev - fuse /dev/fuse rw,user_id=0",
                "91 90 254:50 /media/0/Android/data /storage/emulated/0/Android/data rw - f2fs /dev/block/dm-50 rw",
                "95 1 8:1 / /mnt/media_rw/ABCD rw - vfat /dev/block/vold/public:8,1 rw",
                "96 1 254:60 / /mnt/a rw - ext4 /dev/block/dm-60 rw",
                "97 1 254:60 / /mnt/b rw - fuseblk /dev/block/dm-60 rw",
                "98 1 179:65 / /mnt/media_rw/1234-5678 rw - ext4 /dev/block/vold/public:179,65 rw",
                "99 1 8:17 / /mnt/x rw - f2fs /dev/block/vold/public:8,17 rw");
        Object[][] cases = {
            {254, 50, true},   // /data, also bind-mounted under the FUSE tree
            {254, 0, true},    // the system partition
            {0, 44, false},    // the FUSE mount itself
            {8, 1, false},     // a USB drive (vfat)
            {254, 60, false},  // one device, one mount of it not local
            {0, 1, false},     // not in the table (an internal mount, a memory file)
            {179, 65, false},  // an SD card formatted ext4: removable, never local
            {8, 17, false},    // a USB drive formatted f2fs, from vold's public volumes
        };
        int bad = 0;
        for (Object[] c : cases) {
            if (Mounts.localDevice((Integer) c[0], (Integer) c[1], mi) != (Boolean) c[2]) bad++;
        }
        // dev_t encoding: major 254, minor 50, and a large minor.
        long dev = (254L << 8) | 50;
        if (Mounts.major(dev) != 254 || Mounts.minor(dev) != 50) bad++;
        long big = ((300L & 0xff) | ((300L & ~0xffL) << 12)) | (7L << 8);
        if (Mounts.major(big) != 7 || Mounts.minor(big) != 300) bad++;
        if (bad == 0) pass("local device check by mount table", cases.length + " devices, dev_t decoding");
        else fail("local device check by mount table", bad + " wrong");
    }

    // The fuzzing server: random replies, then mutations of valid ones.
    static void fuzz(int rounds) throws Exception {
        Random rnd = new Random(20261117);
        int R = GuestLink.REPLY_MAGIC;
        byte[][] seeds = {
            cat(reply(R, 0, 1, 2, 1, 0, 8), new byte[] {1, 2, 3, 4, 5, 6, 7, 8}, end(0)),
            cat(reply(R, 0, 2, 1, 2, 90, 8), new byte[] {0, 0, 0, 0, 9, 9, 9, 9}, end(0)),
            cat(reply(R, 0, 1, 2, 1, 0, 8), new byte[8], end(3)),
            cat(reply(R, 0, 2, 7, 9, 1, 0), end(0)),
            cat(reply(R, 3, 0, 0, 0, 0, 0), end(3)),
        };
        int[] ops = {GuestLink.OP_THUMBNAIL, GuestLink.OP_THUMBNAIL, GuestLink.OP_THUMBNAIL, GuestLink.OP_PROBE,
            GuestLink.OP_PROBE};
        int refused = 0, accepted = 0, bad = 0;
        long worst = 0;
        List<String> problems = new ArrayList<>();
        for (int i = 0; i < rounds; i++) {
            int s = rnd.nextInt(seeds.length + 1);
            byte[] reply;
            int op;
            if (s == seeds.length) {
                reply = new byte[rnd.nextInt(2200)];
                rnd.nextBytes(reply);
                op = new int[] {GuestLink.OP_THUMBNAIL, GuestLink.OP_PROBE}[rnd.nextInt(2)];
            } else {
                reply = seeds[s].clone();
                op = ops[s];
                int k = 1 + rnd.nextInt(4);
                for (int j = 0; j < k; j++) {
                    int at = rnd.nextInt(reply.length);
                    switch (rnd.nextInt(5)) {
                        case 0: reply[at] = (byte) rnd.nextInt(); break;
                        case 1: reply[at] ^= (byte) (1 << rnd.nextInt(8)); break;
                        case 2: reply = java.util.Arrays.copyOf(reply, at); break;
                        case 3: if (reply.length >= 32) ByteBuffer.wrap(reply).order(ByteOrder.LITTLE_ENDIAN)
                                .putInt(4 * (3 + rnd.nextInt(5)), rnd.nextInt(5) == 0 ? -1 : rnd.nextInt(70000));
                            break;
                        default: reply = cat(reply, new byte[rnd.nextInt(64)]); break;
                    }
                    if (reply.length == 0) break;
                }
            }
            byte[] send = reply;
            boolean drip = rnd.nextInt(50) == 0;
            int maxW = 1 + rnd.nextInt(4), maxH = 1 + rnd.nextInt(4);
            Object r = stub((in, out) -> {
                if (drip) {
                    for (byte b : send) {
                        out.write(b);
                        out.flush();
                        Thread.sleep(50);
                    }
                } else {
                    out.write(send);
                }
            }, op, maxW, maxH, 1500);
            long ms = sLastCallMs;
            worst = Math.max(worst, ms);
            String why = broken(r, op, maxW, maxH);
            if (r instanceof GuestLink.ProtocolException) {
                refused++;
            } else if (r instanceof GuestLink.Answer && why == null) {
                accepted++;
            } else {
                bad++;
                if (problems.size() < 5) problems.add(r + " " + why);
            }
        }
        if (bad == 0 && worst < 1700) {
            pass("fuzzing server", rounds + " replies: " + refused + " refused, " + accepted
                    + " accepted within every rule, worst " + worst + " ms");
        } else {
            fail("fuzzing server", bad + " broke a rule or threw: " + problems + ", worst " + worst + " ms");
        }
    }

    static void schedulerChecks() throws Exception {
        Scheduler s = new Scheduler();
        List<Scheduler.Job> flood = new ArrayList<>();
        int accepted = 0;
        for (int i = 0; i < 40; i++) {
            Scheduler.Job j = new Scheduler.Job("flooder", false, 1) {
                @Override void run() {}
            };
            if (s.offer(j)) accepted++;
            flood.add(j);
        }
        Scheduler.Job other = new Scheduler.Job("other", false, Long.MAX_VALUE) {
            @Override void run() {}
        };
        Scheduler.Job urgent = new Scheduler.Job("flooder", true, Long.MAX_VALUE) {
            @Override void run() {}
        };
        boolean otherIn = s.offer(other);
        boolean urgentIn = s.offer(urgent);
        Scheduler.Job first = s.take(); // an expired job is still handed out, so its holder can release
        Scheduler.Job second = s.take();
        int drained = 2;
        while (s.size() > 0) {
            s.take();
            drained++;
        }
        boolean ok = accepted == Scheduler.MAX_PER_LANE && otherIn && !urgentIn && first == flood.get(0)
                && second == other && drained == accepted + 1;
        Scheduler s2 = new Scheduler();
        Scheduler.Job bg = new Scheduler.Job("x", false, Long.MAX_VALUE) {
            @Override void run() {}
        };
        Scheduler.Job fg = new Scheduler.Job("y", true, Long.MAX_VALUE) {
            @Override void run() {}
        };
        s2.offer(bg);
        s2.offer(fg);
        ok &= s2.take() == fg;
        // Aging: a steady stream of waiting jobs lets one background job through after every WAITING_BURST.
        Scheduler s4 = new Scheduler();
        Scheduler.Job slowBg = new Scheduler.Job("scan", false, Long.MAX_VALUE) {
            @Override void run() {}
        };
        s4.offer(slowBg);
        int servedBefore = -1;
        for (int i = 0; i < 2 * Scheduler.WAITING_BURST && servedBefore < 0; i++) {
            s4.offer(new Scheduler.Job("app" + (i % 3), true, Long.MAX_VALUE) {
                @Override void run() {}
            });
            s4.offer(new Scheduler.Job("app" + (i % 3), true, Long.MAX_VALUE) {
                @Override void run() {}
            });
            if (s4.take() == slowBg) servedBefore = i;
        }
        check("scheduler: background work ages past a stream of waiting jobs",
                servedBefore == Scheduler.WAITING_BURST, "background served at take " + servedBefore);
        // The total cap: many lanes fill the queue to MAX_TOTAL and no further.
        Scheduler s3 = new Scheduler();
        int total = 0;
        for (int lane = 0; lane < 20; lane++) {
            for (int i = 0; i < Scheduler.MAX_PER_LANE; i++) {
                if (s3.offer(new Scheduler.Job("l" + lane, false, 1) {
                    @Override void run() {}
                })) {
                    total++;
                }
            }
        }
        ok &= total == Scheduler.MAX_TOTAL;
        if (ok) {
            pass("scheduler", "flood capped at " + accepted + ", other lane second, user first, expired jobs handed"
                    + " out, total capped at " + total);
        } else {
            fail("scheduler", "accepted " + accepted + " other " + otherIn + " urgent " + urgentIn + " drained "
                    + drained + " total " + total);
        }
    }

    // The raw camera files a probe reads whole (DecodeService.read): the VM program's raw formats, nothing else.
    static void rawCameraChecks() {
        String[] raw = {"II*\0\10\0\0\0", "MM\0*\0\0\0\10", "IIRO\10\0\0\0", "IIU\0\10\0\0\0",
                "FUJIFILMCCD-RAW 0201"};
        String[] other = {"\377\330\377\340\0\20JF", "\211PNG\r\n\32\n", "II*\0", "FUJIFILMCCD-RA",
                "MM\0\52"};
        for (String r : raw) {
            byte[] b = r.getBytes(java.nio.charset.StandardCharsets.ISO_8859_1);
            check("raw camera file: " + r.substring(0, 4).replace('\0', '0'), GuestLink.rawCamera(b, b.length), "");
        }
        for (String o : other) {
            byte[] b = o.getBytes(java.nio.charset.StandardCharsets.ISO_8859_1);
            check("not a raw camera file: " + b.length + " bytes", !GuestLink.rawCamera(b, b.length), "");
        }
    }

    static void cacheChecks() {
        ResultCache c = new ResultCache();
        GuestLink.Answer big = new GuestLink.Answer();
        big.pixels = new byte[ResultCache.MAX_ENTRY_BYTES + 1];
        Object kBig = ResultCache.key(new byte[32], 3, 1, 1, 0);
        c.put(kBig, big, null);
        boolean ok = c.get(kBig) == null;
        int stored = 0;
        for (int i = 0; i < 40; i++) {
            GuestLink.Answer a = new GuestLink.Answer();
            a.pixels = new byte[1 << 20];
            byte[] d = new byte[32];
            d[0] = (byte) i;
            c.put(ResultCache.key(d, 3, 1, 1, 0), a, null);
        }
        for (int i = 0; i < 40; i++) {
            byte[] d = new byte[32];
            d[0] = (byte) i;
            if (c.get(ResultCache.key(d, 3, 1, 1, 0)) != null) stored++;
        }
        ok &= stored > 0 && stored * ((1 << 20) + 1024L) <= ResultCache.MAX_BYTES;
        byte[] d = new byte[32];
        d[0] = 39;
        ok &= c.get(ResultCache.key(d, 3, 1, 1, 0)) != null && c.get(ResultCache.key(d, 3, 2, 1, 0)) == null;
        if (ok) pass("result cache", stored + " of 40 one-MiB answers kept, oversize refused, keys exact");
        else fail("result cache", "stored " + stored);
    }

    // --- The real VM program, built for the build machine (decoder_vm_hosttest), over a Unix socket ---------------

    static final class UnixChannel implements GuestLink.Channel {
        private final java.nio.channels.SocketChannel mCh;
        private final java.nio.channels.Selector mSel;

        UnixChannel(String path) throws IOException {
            mCh = java.nio.channels.SocketChannel.open(java.net.StandardProtocolFamily.UNIX);
            mCh.connect(java.net.UnixDomainSocketAddress.of(path));
            mCh.configureBlocking(false);
            mSel = java.nio.channels.Selector.open();
        }

        private void await(int ops, long deadline) throws IOException {
            for (;;) {
                long left = deadline - now();
                if (left <= 0) throw new InterruptedIOException("deadline");
                java.nio.channels.SelectionKey k = mCh.register(mSel, ops);
                int n = mSel.select(left);
                mSel.selectedKeys().clear();
                k.interestOps(0);
                if (n > 0) return;
            }
        }

        @Override
        public int read(byte[] b, int off, int len, long deadline) throws IOException {
            for (;;) {
                int n = mCh.read(java.nio.ByteBuffer.wrap(b, off, len));
                if (n < 0) return 0;
                if (n > 0) return n;
                await(java.nio.channels.SelectionKey.OP_READ, deadline);
            }
        }

        @Override
        public void write(byte[] b, int off, int len, long deadline) throws IOException {
            java.nio.ByteBuffer buf = java.nio.ByteBuffer.wrap(b, off, len);
            while (buf.hasRemaining()) {
                if (mCh.write(buf) == 0) await(java.nio.channels.SelectionKey.OP_WRITE, deadline);
            }
        }

        @Override
        public void close() throws IOException {
            mSel.close();
            mCh.close();
        }
    }

    static byte[] file(java.io.File dir, String name) throws IOException {
        return java.nio.file.Files.readAllBytes(new java.io.File(dir, name).toPath());
    }

    static byte[] replace(byte[] in, byte[] from, byte[] to) {
        byte[] out = in.clone();
        outer:
        for (int i = 0; i + from.length <= in.length; i++) {
            for (int j = 0; j < from.length; j++) if (in[i + j] != from[j]) continue outer;
            System.arraycopy(to, 0, out, i, to.length);
            return out;
        }
        return out;
    }

    static String show(Object r) {
        if (!(r instanceof GuestLink.Answer)) return String.valueOf(r);
        GuestLink.Answer a = (GuestLink.Answer) r;
        return "status " + a.status + (a.status == 0 ? " " + a.width + "x" + a.height + " extra " + a.extra : "");
    }

    // --- Decoder's decisions, with a fake VM and a fake clock -------------------------------------------------------

    /** A link's other end: serves a scripted reply and swallows the request. Optionally ends or fails early. */
    static final class FakeChannel implements GuestLink.Channel {
        private final byte[] mReply;
        private final int mServe; // bytes of the reply served before the stream ends
        private int mAt;

        FakeChannel(byte[] reply) {
            this(reply, reply.length);
        }

        FakeChannel(byte[] reply, int serve) {
            mReply = reply;
            mServe = serve;
        }

        @Override
        public int read(byte[] b, int off, int len, long deadline) {
            int k = Math.min(len, mServe - mAt);
            if (k <= 0) return 0;
            System.arraycopy(mReply, mAt, b, off, k);
            mAt += k;
            return k;
        }

        @Override
        public void write(byte[] b, int off, int len, long deadline) {}

        @Override
        public void close() {}
    }

    /** The VM as Decoder sees it: links from a script, counters of what Decoder asked for. */
    static final class FakeVm implements Decoder.Vm {
        // Each entry: a channel, a reply (byte[], a fresh channel each time) or an IOException (no start).
        final java.util.ArrayDeque<Object> script = new java.util.ArrayDeque<>();
        final java.util.ArrayDeque<Object> smallScript = new java.util.ArrayDeque<>(); // the small lane's
        Object always; // used when the script is empty
        Object smallAlways;
        // Or, when set, a fresh channel for every connection once the script is empty.
        java.util.function.Supplier<GuestLink.Channel> alwaysMade, smallAlwaysMade;
        boolean nextReused;
        boolean lanes;
        boolean countStarts; // a link while the VM is stopped starts it: a new generation
        volatile boolean held;
        volatile int links, smallLinks, stops, drops;
        private boolean mReused;
        private boolean mRunning;

        private final GuestLink[] mLatest = new GuestLink[2];

        @Override
        public synchronized Decoder.Connection link(boolean small, long deadline) throws IOException {
            GuestLink link = connect(small, deadline);
            mLatest[small ? 1 : 0] = link;
            return new Decoder.Connection(link, generation, mReused);
        }

        @Override public synchronized boolean probe(boolean small, int expected, long deadline) throws IOException {
            if (!mRunning || generation != expected) return false;
            link(small, deadline).link.ping(deadline);
            return mRunning && generation == expected;
        }

        private GuestLink connect(boolean small, long deadline) throws IOException {
            Object next;
            synchronized (this) {
                if (small) {
                    smallLinks++;
                    next = !smallScript.isEmpty() ? smallScript.poll()
                            : smallAlwaysMade != null ? smallAlwaysMade.get() : smallAlways;
                } else {
                    links++;
                    next = !script.isEmpty() ? script.poll() : alwaysMade != null ? alwaysMade.get() : always;
                }
                mReused = nextReused;
                nextReused = false;
                if (next instanceof IOException) throw (IOException) next;
                if (countStarts && !mRunning) generation++;
                mRunning = true;
            }
            if (generationOnRead && next instanceof FailingChannel) {
                FakeVm self = this;
                FailingChannel f = (FailingChannel) next;
                return new GuestLink(new GuestLink.Channel() {
                    @Override public int read(byte[] b, int off, int len, long deadline) throws IOException {
                        self.generation++; // another request stopped and started the VM meanwhile
                        return f.read(b, off, len, deadline);
                    }

                    @Override public void write(byte[] b, int off, int len, long deadline) {}

                    @Override public void close() {}
                }, small);
            }
            if (next instanceof byte[] && answerPings) return new GuestLink(new OpChannel((byte[]) next), small);
            return new GuestLink(next instanceof byte[] ? new FakeChannel((byte[]) next) : (GuestLink.Channel) next,
                    small);
        }

        boolean answerPings; // a reply from the script answers a ping as a ping (the warm start after a restart)

        @Override public boolean lanes() {
            return lanes;
        }

        volatile int generation = 1;
        boolean generationOnRead; // the next failing read happens while another request restarts the VM

        @Override public int generation() {
            return generation;
        }

        @Override public String cpus() {
            return lanes ? "2" : "1";
        }

        volatile long stopMillis; // real time a stop takes (a VM stop on the phone takes 0.6 to 1 s)

        volatile boolean stopFails; // the next stop fails before it does anything (an OutOfMemoryError)

        @Override public void stop() {
            if (stopFails) {
                stopFails = false;
                throw new OutOfMemoryError("VM stop (injected)");
            }
            if (stopMillis > 0) {
                try {
                    Thread.sleep(stopMillis);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
            synchronized (this) {
                stops++;
                mRunning = false;
            }
        }

        @Override public synchronized boolean isRunning() {
            return mRunning;
        }

        @Override public synchronized void dropLink(boolean small, Decoder.Connection connection) {
            if (generation == connection.generation && mLatest[small ? 1 : 0] == connection.link) drops++;
        }

        @Override public String lastError() {
            return "";
        }

        @Override public boolean heldDown() {
            return held;
        }

        volatile int endedGeneration = -1; // the VM start that ended on its own (DyingChannel)

        volatile Runnable onEndAsked; // runs when the decoder asks how a start ended (another lane acts meanwhile)

        @Override public boolean endedOnItsOwn(int generation, long waitMillis) {
            Runnable meanwhile = onEndAsked;
            if (meanwhile != null) meanwhile.run();
            return endedGeneration == generation;
        }

        @Override public synchronized void stop(int generation) {
            if (this.generation == generation) stop();
        }

        synchronized void died() {
            endedGeneration = generation;
            mRunning = false;
        }

        // The other lane started the VM again: a new start runs.
        synchronized void startedAgain() {
            generation++;
            mRunning = true;
        }
    }

    /** A link that answers a ping as a ping and anything else with its reply. */
    static final class OpChannel implements GuestLink.Channel {
        private final byte[] mReply;
        private final byte[] mHead = new byte[8];
        private int mHeadAt;
        private FakeChannel mOut;

        OpChannel(byte[] reply) {
            mReply = reply;
        }

        @Override
        public int read(byte[] b, int off, int len, long deadline) {
            if (mOut == null) {
                int op = ByteBuffer.wrap(mHead).order(ByteOrder.LITTLE_ENDIAN).getInt(4);
                mOut = new FakeChannel(op == GuestLink.OP_PING
                        ? cat(reply(GuestLink.REPLY_MAGIC, 0, 0, 0, 0, 2, 0), end(0)) : mReply);
            }
            return mOut.read(b, off, len, deadline);
        }

        @Override
        public void write(byte[] b, int off, int len, long deadline) {
            int k = Math.min(len, mHead.length - mHeadAt);
            if (k > 0) System.arraycopy(b, off, mHead, mHeadAt, k);
            mHeadAt += Math.max(k, 0);
        }

        @Override public void close() {}
    }

    /** A link to a VM that ends on its own (a guest kernel panic) once the request is sent: the connection breaks. */
    static final class DyingChannel implements GuestLink.Channel {
        final FakeVm vm;
        final java.util.concurrent.CountDownLatch release; // null: at once

        DyingChannel(FakeVm vm, java.util.concurrent.CountDownLatch release) {
            this.vm = vm;
            this.release = release;
        }

        @Override
        public int read(byte[] b, int off, int len, long deadline) throws IOException {
            if (release != null) {
                try {
                    release.await();
                } catch (InterruptedException e) {
                    throw new java.io.InterruptedIOException();
                }
            }
            vm.died();
            throw new IOException("connection reset by the VM's end");
        }

        @Override public void write(byte[] b, int off, int len, long deadline) {}

        @Override public void close() {}
    }

    /** A link whose reads fail: with an OutOfMemoryError (the service's own heap) or past its deadline. */
    static final class FailingChannel implements GuestLink.Channel {
        final boolean outOfMemory;

        FailingChannel(boolean outOfMemory) {
            this.outOfMemory = outOfMemory;
        }

        @Override
        public int read(byte[] b, int off, int len, long deadline) throws IOException {
            if (outOfMemory) throw new OutOfMemoryError("service heap");
            throw new java.io.InterruptedIOException("deadline");
        }

        @Override public void write(byte[] b, int off, int len, long deadline) {}

        @Override public void close() {}
    }

    /** A big lane that holds its reply until released: a large decode in progress. */
    static final class HeldChannel implements GuestLink.Channel {
        final java.util.concurrent.CountDownLatch release = new java.util.concurrent.CountDownLatch(1);
        private final FakeChannel mReply;

        HeldChannel(byte[] reply) {
            mReply = new FakeChannel(reply);
        }

        @Override
        public int read(byte[] b, int off, int len, long deadline) throws IOException {
            try {
                release.await();
            } catch (InterruptedException e) {
                throw new java.io.InterruptedIOException();
            }
            return mReply.read(b, off, len, deadline);
        }

        @Override public void write(byte[] b, int off, int len, long deadline) {}

        @Override public void close() {}
    }

    /** A streamed file: fails while sent when asked to, and reports a digest of what was sent. */
    static final class FakeSource implements Decoder.StreamedSource {
        final int len;
        final boolean fails;
        final byte[] sent;

        FakeSource(int len, boolean fails, byte[] sent) {
            this.len = len;
            this.fails = fails;
            this.sent = sent;
        }

        @Override public long length() {
            return len;
        }

        @Override public void readFully(byte[] b, int off, int n, long deadline) throws IOException {
            if (fails) throw new IOException("file shrank");
        }

        @Override public byte[] sentDigest() {
            return sent;
        }

        @Override public void close() {}
    }

    static final long FAR = Long.MAX_VALUE / 4;

    static byte[] probeOk() {
        return cat(reply(GuestLink.REPLY_MAGIC, 0, 1, 5, 5, 0, 0), end(0));
    }

    static byte[] failure(int status) {
        return cat(reply(GuestLink.REPLY_MAGIC, status, 0, 0, 0, 0, 0), end(status));
    }

    static byte[] thumbOk(int w, int h) {
        return cat(reply(GuestLink.REPLY_MAGIC, 0, 1, w, h, 0, w * h * 4), new byte[w * h * 4], end(0));
    }

    // An Ultra HDR thumbnail: opaque black base, its gain block and an opaque gain map.
    static byte[] hdrReply(int w, int h, int gw, int gh) {
        byte[] base = new byte[w * h * 4];
        for (int i = 3; i < base.length; i += 4) base[i] = (byte) 255;
        byte[] gain = new byte[gw * gh * 4];
        for (int i = 3; i < gain.length; i += 4) gain[i] = (byte) 255;
        return cat(reply(GuestLink.REPLY_MAGIC, 0, 1, w, h, 0, base.length + GuestLink.GAIN_BLOCK_BYTES + gain.length),
                base, gainBlock(gw, gh, gainParams()), gain, end(0));
    }

    // The caller's part of a request's end: it gives back its reference to the answer's pixels (the cache may keep
    // its own), as DecodeService does once it made a handle and the handle went.
    static Decoder.Request taken(Decoder.Request r) {
        r.releaseCharge();
        return r;
    }

    // What the decoder holds once nothing is in flight and its cache is cleared: 0 unless something leaked.
    static long idleHeld(Decoder d) {
        d.clearCache();
        return d.held();
    }

    static Decoder.Request probe(Decoder d, byte[] file, String lane) {
        if (!d.reserve(lane, file.length)) throw new IllegalStateException("no budget for the test input");
        return taken(d.run(new Decoder.Request(GuestLink.OP_PROBE, 0, 0, file, file.length, file.length, lane, false,
                FAR).forUser(0)));
    }

    static Decoder.Request thumb(Decoder d, byte[] file, int box, String lane) {
        if (!d.reserve(lane, file.length)) throw new IllegalStateException("no budget for the test input");
        return taken(d.run(new Decoder.Request(GuestLink.OP_THUMBNAIL, box, box, file, file.length, file.length, lane,
                false, FAR).forUser(0)));
    }

    static Decoder.Request streamed(Decoder d, FakeSource src, byte[] digest, String lane) {
        Decoder.Request r = new Decoder.Request(GuestLink.OP_THUMBNAIL, 64, 64, null, src.len, 0, lane, false, FAR)
                .forUser(0);
        r.source = src;
        r.digest = digest;
        return taken(d.run(r));
    }

    static void check(String what, boolean ok, String detail) {
        if (ok) pass(what, detail); else fail(what, detail);
    }

    /** A request of user {@code user} on its own thread: its status, or Integer.MIN_VALUE until it ends. */
    static Thread request(Decoder d, int op, byte[] file, int user, boolean urgent, String lane, int[] status,
            int at, List<Integer> order) {
        return request(d, op, file, user, false, urgent, lane, status, at, order);
    }

    /** {@link #request}, shared ({@code shared}: SystemUI's or the system server's own image) or per-user content. */
    static Thread request(Decoder d, int op, byte[] file, int user, boolean shared, boolean urgent, String lane,
            int[] status, int at, List<Integer> order) {
        Thread t = new Thread(() -> {
            if (!d.reserve(lane, file.length)) {
                status[at] = -99;
                return;
            }
            int box = op == GuestLink.OP_THUMBNAIL ? 8 : 0;
            Decoder.Request q = new Decoder.Request(op, box, box, file, file.length, file.length, lane, urgent, FAR)
                    .forUser(user);
            Decoder.Request r = taken(d.run(shared ? q.sharedImage() : q));
            status[at] = r.status;
            synchronized (order) {
                order.add(at);
            }
        });
        t.start();
        return t;
    }

    // The users of per-user content among the users a VM start saw (ANY_USER: shared images and work of no user).
    static int perUser(java.util.Set<Integer> users) {
        int n = 0;
        for (int u : users) if (u != Decoder.ANY_USER) n++;
        return n;
    }

    // One user's per-user content in the VM: every VM start sees per-user content of one user only, urgent requests
    // switch at once and in the order they came, background work is batched, shared images of every user go into
    // any VM start without a switch, a request of no known user never reaches the VM, answers are kept per owner user.
    // Idle restarts never: the one-user checks count VM starts.
    static final Decoder.Limits NO_IDLE_RESTARTS = limits(Long.MAX_VALUE / 4, Integer.MAX_VALUE, Long.MAX_VALUE / 4);

    static Decoder.Limits limits(long ageMillis, int images, long gapMillis) {
        return new Decoder.Limits() {
            @Override public long recycleAgeMillis() {
                return ageMillis;
            }

            @Override public int recycleImages() {
                return images;
            }

            @Override public long idleRestartGapMillis() {
                return gapMillis;
            }
        };
    }

    // Every request sent to a VM, in the order sent: {decoder, VM start, user, shared}. Each fake VM counts its starts
    // from 1, so the checks number their decoders (decoder()).
    static final List<int[]> SENT = java.util.Collections.synchronizedList(new ArrayList<>());
    static volatile int sDecoder;

    static Decoder decoder(FakeVm vm, Scheduler.Clock c) {
        sDecoder++;
        return new Decoder(vm, c);
    }

    static void recordSent() {
        Decoder.sAllSentForTest = (generation, r) -> {
            if (r.user != Decoder.ANY_USER) SENT.add(new int[] {sDecoder, generation, r.user, r.shared ? 1 : 0});
        };
    }

    // The tight user rule over SENT: a per-user request of a user only goes into a VM start that got no image of
    // another user before it, shared images included. Null when it holds, else the first break.
    static String perUserAfterOther() {
        java.util.Map<Long, java.util.Set<Integer>> seen = new java.util.HashMap<>();
        synchronized (SENT) {
            for (int[] x : SENT) {
                long start = ((long) x[0] << 32) | x[1];
                java.util.Set<Integer> before = seen.computeIfAbsent(start, k -> new java.util.TreeSet<>());
                if (x[3] == 0) {
                    for (int u : before) {
                        if (u != x[2]) return "decoder " + x[0] + " VM start " + x[1] + ": per-user request of user "
                                + x[2] + " after an image of user " + u + " (" + before + ")";
                    }
                }
                before.add(x[2]);
            }
        }
        return null;
    }

    static void userChecks() throws Exception {
        java.util.concurrent.atomic.AtomicLong clock = new java.util.concurrent.atomic.AtomicLong(1000);
        Scheduler.Clock c = clock::get;
        Decoder.sLimits = NO_IDLE_RESTARTS;
        java.util.Map<Integer, java.util.Set<Integer>> usersPerStart = new java.util.concurrent.ConcurrentHashMap<>();
        Decoder.sSentForTest = (generation, user) ->
                usersPerStart.computeIfAbsent(generation, g -> java.util.concurrent.ConcurrentHashMap.newKeySet())
                        .add(user);
        recordSent();
        // The fake clock moves on its own, so idle times and background waits pass.
        Thread ticker = new Thread(() -> {
            try {
                for (;;) {
                    Thread.sleep(5);
                    clock.addAndGet(50);
                }
            } catch (InterruptedException e) {
                // done
            }
        });
        ticker.setDaemon(true);
        ticker.start();
        try {
            // Background work of two users at once, on both lanes: no VM start ever holds both, and the work is
            // batched into few starts.
            FakeVm vm = new FakeVm();
            vm.countStarts = true;
            vm.lanes = true;
            vm.always = thumbOk(8, 8);
            vm.smallAlways = thumbOk(8, 8);
            Decoder d = decoder(vm, c);
            int n = 40;
            int[] status = new int[n];
            java.util.Arrays.fill(status, Integer.MIN_VALUE);
            List<Integer> order = new ArrayList<>();
            List<Thread> threads = new ArrayList<>();
            for (int i = 0; i < n; i++) {
                int user = i % 2 == 0 ? 0 : 10;
                byte[] file = i % 4 < 2 ? new byte[] {(byte) i, 1} : new byte[GuestLink.SMALL_INPUT_BYTES + 1 + i];
                threads.add(request(d, GuestLink.OP_THUMBNAIL, file, user, false, user + "/app" + (i % 3), status, i,
                        order));
            }
            for (Thread t : threads) t.join(30000);
            boolean allOk = true;
            for (int st : status) allOk &= st == GuestLink.OK;
            boolean oneUser = true;
            for (java.util.Set<Integer> users : usersPerStart.values()) oneUser &= perUser(users) <= 1;
            check("users: two users' background work never meets in one VM start", allOk && oneUser
                    && d.switches() <= 4 && idleHeld(d) == 0, "all ok " + allOk + ", users per start " + usersPerStart
                    + ", switches " + d.switches() + ", held " + d.held());

            // An urgent request of another user while one user's background work runs: a switch at once, the urgent
            // request answered before the rest of the background work. The background work is answered too.
            usersPerStart.clear();
            vm = new FakeVm();
            vm.countStarts = true;
            HeldChannel busy = new HeldChannel(thumbOk(8, 8));
            vm.script.add(busy);
            vm.always = thumbOk(8, 8);
            d = decoder(vm, c);
            status = new int[12];
            java.util.Arrays.fill(status, Integer.MIN_VALUE);
            order = new ArrayList<>();
            threads = new ArrayList<>();
            threads.add(request(d, GuestLink.OP_THUMBNAIL, new byte[] {1}, 0, false, "0/scan", status, 0, order));
            Thread.sleep(100); // user 0's first background request is in the VM
            for (int i = 1; i < 10; i++) {
                threads.add(request(d, GuestLink.OP_THUMBNAIL, new byte[] {(byte) (10 + i)}, 0, false, "0/scan",
                        status, i, order));
            }
            Thread.sleep(100);
            threads.add(request(d, GuestLink.OP_THUMBNAIL, new byte[] {99}, 10, true, "10/notes", status, 10, order));
            Thread.sleep(100);
            boolean waitedForTheVm = status[10] == Integer.MIN_VALUE; // the request in the VM is not done yet
            busy.release.countDown();
            for (Thread t : threads) t.join(30000);
            // The request in the VM and the urgent one end right after each other: their threads note them in
            // either order. Every other background request comes after the urgent one.
            int urgentAt = order.indexOf(10);
            boolean beforeRest = urgentAt <= 1 && order.indexOf(0) <= 1;
            for (int i = 1; i < 10; i++) beforeRest &= order.indexOf(i) > urgentAt;
            boolean oneUser2 = true;
            for (java.util.Set<Integer> users : usersPerStart.values()) oneUser2 &= perUser(users) <= 1;
            check("users: an urgent request of another user switches at once, after the request in the VM",
                    waitedForTheVm && beforeRest && status[10] == GuestLink.OK && oneUser2 && d.switches() >= 1,
                    "urgent answered at " + urgentAt + " of " + order + ", users per start " + usersPerStart
                            + ", switches " + d.switches());

            // Urgent requests of two users go in the order they came, each switch only when the oldest one is of
            // the other user: 0, 0, 10, 10, 0 is three VM starts, not five. Each request is queued before the next
            // one is made (its order is known, not a guess from thread timing), and the order is the one the requests
            // reach the VM in (bind), not the one their callers' threads happen to return in.
            usersPerStart.clear();
            vm = new FakeVm();
            vm.countStarts = true;
            HeldChannel hold = new HeldChannel(thumbOk(8, 8));
            vm.script.add(hold);
            vm.always = thumbOk(8, 8);
            d = decoder(vm, c);
            status = new int[5];
            java.util.Arrays.fill(status, Integer.MIN_VALUE);
            threads = new ArrayList<>();
            java.util.Map<Decoder.Request, Integer> names = new java.util.concurrent.ConcurrentHashMap<>();
            List<Integer> sent = java.util.Collections.synchronizedList(new ArrayList<>());
            java.util.function.BiConsumer<Integer, Decoder.Request> all = Decoder.sAllSentForTest;
            Decoder.sAllSentForTest = (generation, r) -> {
                if (all != null) all.accept(generation, r);
                Integer name = names.get(r);
                if (name != null) sent.add(name);
            };
            int[] users = {0, 0, 10, 10, 0};
            boolean queuedInOrder = true;
            try {
                for (int i = 0; i < users.length; i++) {
                    byte[] file = {(byte) (40 + i)};
                    String lane = users[i] + "/a" + i;
                    if (!d.reserve(lane, file.length)) throw new IllegalStateException("no budget for the test input");
                    Decoder.Request q = new Decoder.Request(GuestLink.OP_THUMBNAIL, 8, 8, file, file.length,
                            file.length, lane, true, FAR).forUser(users[i]);
                    names.put(q, i);
                    int at = i;
                    Decoder dd = d;
                    int[] st = status;
                    int before = TurnChecks.queued(d);
                    Thread t = new Thread(() -> st[at] = taken(dd.run(q)).status);
                    t.start();
                    threads.add(t);
                    // The first one goes into the VM (held there), each later one waits in the queue.
                    queuedInOrder &= waitFor(() -> {
                        try {
                            return at == 0 ? sent.size() == 1 : TurnChecks.queued(dd) > before;
                        } catch (Exception e) {
                            return false;
                        }
                    }, 3000);
                }
                hold.release.countDown();
                for (Thread t : threads) t.join(30000);
            } finally {
                Decoder.sAllSentForTest = all;
            }
            check("users: urgent requests of two users reach the VM in the order they came, three VM starts",
                    queuedInOrder && sent.equals(java.util.Arrays.asList(0, 1, 2, 3, 4)) && usersPerStart.size() == 3
                            && allOk(status), "queued in order " + queuedInOrder + ", sent " + sent
                            + ", users per start " + usersPerStart + ", statuses " + java.util.Arrays.toString(status));

            // Shared images of two users in turn (SystemUI's notifications of the personal and the work profile): no
            // switch at all while the run took no per-user content, and they never bind a VM start. Once it took
            // user 0's per-user content (a switch: the run had user 10's images), user 10's next shared image needs
            // a fresh run.
            usersPerStart.clear();
            vm = new FakeVm();
            vm.countStarts = true;
            vm.always = thumbOk(8, 8);
            d = decoder(vm, c);
            status = new int[10];
            java.util.Arrays.fill(status, Integer.MIN_VALUE);
            order = new ArrayList<>();
            for (int i = 0; i < 8; i++) {
                int user = i % 2 == 0 ? 0 : 10;
                request(d, GuestLink.OP_THUMBNAIL, new byte[] {(byte) (50 + i)}, user, true, true, user + "/sysui",
                        status, i, order).join(30000);
            }
            int sharedSwitches = d.switches();
            int sharedStarts = usersPerStart.size();
            request(d, GuestLink.OP_THUMBNAIL, new byte[] {58}, 0, false, true, "0/mp", status, 8, order).join(30000);
            request(d, GuestLink.OP_THUMBNAIL, new byte[] {59}, 10, true, true, "10/sysui", status, 9, order)
                    .join(30000);
            boolean sharedOk = true;
            for (int st : status) sharedOk &= st == GuestLink.OK;
            check("users: shared images of two users in turn share a VM start until it takes per-user content",
                    sharedOk && sharedSwitches == 0 && sharedStarts == 1 && d.switches() == 2
                            && usersPerStart.size() == 3, "switches " + sharedSwitches + " then " + d.switches()
                            + ", users per start " + usersPerStart);

            // Per-user content of two users in turn (thumbnails of the personal and the work profile): a switch each
            // time, and per-user content of two users never in one VM start, shared images beside either.
            usersPerStart.clear();
            vm = new FakeVm();
            vm.countStarts = true;
            vm.always = thumbOk(8, 8);
            d = decoder(vm, c);
            status = new int[8];
            java.util.Arrays.fill(status, Integer.MIN_VALUE);
            order = new ArrayList<>();
            for (int i = 0; i < 8; i++) {
                int user = (i / 2) % 2 == 0 ? 0 : 10;
                boolean shared = i % 2 == 1; // every second one SystemUI's, of the same user
                request(d, GuestLink.OP_THUMBNAIL, new byte[] {(byte) (70 + i)}, user, shared, true,
                        user + (shared ? "/sysui" : "/mp"), status, i, order).join(30000);
            }
            boolean perOk = true;
            for (int st : status) perOk &= st == GuestLink.OK;
            boolean onePer = true;
            for (java.util.Set<Integer> seen : usersPerStart.values()) onePer &= perUser(seen) <= 1;
            check("users: per-user content of two users in turn switches, never two in one VM start", perOk && onePer
                    && d.switches() == 3, "switches " + d.switches() + ", users per start " + usersPerStart);

            // A request of no known user: refused, never sent, its budget back.
            vm = new FakeVm();
            vm.always = probeOk();
            d = decoder(vm, c);
            byte[] f = {5, 5, 5};
            d.reserve("x", f.length);
            Decoder.Request none = d.run(new Decoder.Request(GuestLink.OP_PROBE, 0, 0, f, f.length, f.length, "x",
                    true, FAR));
            check("users: a request of no known user never reaches the VM", none.status == Decoder.UNAVAILABLE
                    && vm.links == 0 && idleHeld(d) == 0, "status " + none.status + ", links " + vm.links);

            // Answers are kept per owner user: the same file of another user goes to the VM again (in its own VM
            // start), the first user's second ask is answered from the cache.
            usersPerStart.clear();
            vm = new FakeVm();
            vm.countStarts = true;
            vm.always = probeOk();
            d = decoder(vm, c);
            byte[] same = {7, 7, 7, 7};
            int[] st = new int[3];
            List<Integer> o = new ArrayList<>();
            request(d, GuestLink.OP_PROBE, same, 0, true, "0/a", st, 0, o).join(30000);
            int linksAfterFirst = vm.links;
            request(d, GuestLink.OP_PROBE, same, 10, true, "10/a", st, 1, o).join(30000);
            int linksAfterOther = vm.links;
            request(d, GuestLink.OP_PROBE, same, 0, true, "0/a", st, 2, o).join(30000);
            check("users: answers are kept per owner user", st[0] == GuestLink.OK && st[1] == GuestLink.OK
                    && st[2] == GuestLink.OK && linksAfterOther == linksAfterFirst + 1 && vm.links == linksAfterOther
                    && usersPerStart.size() == 2, "links " + linksAfterFirst + "/" + linksAfterOther + "/" + vm.links
                    + ", users per start " + usersPerStart);
            String broken = perUserAfterOther();
            check("users: per-user content never follows another user's image in a VM start", broken == null,
                    broken == null ? SENT.size() + " requests sent" : broken);
        } finally {
            ticker.interrupt();
            Decoder.sSentForTest = null;
            Decoder.sAllSentForTest = null;
            Decoder.sLimits = Decoder.DEFAULT_LIMITS;
        }
    }

    static boolean waitFor(java.util.function.BooleanSupplier what, long realMillis) throws InterruptedException {
        long until = System.nanoTime() + realMillis * 1000000;
        while (!what.getAsBoolean()) {
            if (System.nanoTime() > until) return false;
            Thread.sleep(10);
        }
        return true;
    }

    static boolean allOk(int[] status) {
        for (int st : status) if (st != GuestLink.OK) return false;
        return true;
    }

    static int[] unset(int n) {
        int[] a = new int[n];
        java.util.Arrays.fill(a, Integer.MIN_VALUE);
        return a;
    }

    // The VM start the last request of this decoder was sent to (SENT).
    static int lastStart() {
        synchronized (SENT) {
            return SENT.isEmpty() ? -1 : SENT.get(SENT.size() - 1)[1];
        }
    }

    // Restarts kept out of the way: the tight user rule, shared images held while a user browses, clean and recycle
    // restarts when idle (rate-limited, the VM up again at once), early switches, images that brought the VM down.
    static void restartChecks() throws Exception {
        java.util.concurrent.atomic.AtomicLong clock = new java.util.concurrent.atomic.AtomicLong(1000);
        Scheduler.Clock c = clock::get;
        Thread ticker = new Thread(() -> {
            try {
                for (;;) {
                    Thread.sleep(5);
                    clock.addAndGet(50); // ten times real time
                }
            } catch (InterruptedException e) {
                // done
            }
        });
        ticker.setDaemon(true);
        ticker.start();
        recordSent();
        byte[] big = new byte[GuestLink.SMALL_INPUT_BYTES + 100];
        try {
            // The tight rule: a shared image of user 10 never goes into a run that took user 0's per-user content (a
            // fresh one for it), and user 0's next per-user request goes into a fresh VM start, never after it.
            Decoder.sLimits = NO_IDLE_RESTARTS;
            FakeVm vm = new FakeVm();
            vm.countStarts = true;
            vm.always = thumbOk(8, 8);
            Decoder d = decoder(vm, c);
            int[] st = unset(3);
            List<Integer> o = new ArrayList<>();
            request(d, GuestLink.OP_THUMBNAIL, new byte[] {80}, 0, false, true, "0/mp", st, 0, o).join(30000);
            Thread.sleep(300); // user 0 paused: the shared image is not held
            request(d, GuestLink.OP_THUMBNAIL, new byte[] {81}, 10, true, true, "10/sysui", st, 1, o).join(30000);
            int sharedStart = lastStart();
            request(d, GuestLink.OP_THUMBNAIL, new byte[] {82}, 0, false, true, "0/mp", st, 2, o).join(30000);
            int perUserStart = lastStart();
            check("restarts: per-user content never goes into a run that took another user's shared image",
                    allOk(st) && d.switches() == 2 && perUserStart == sharedStart + 1,
                    "statuses " + java.util.Arrays.toString(st) + ", switches " + d.switches() + ", starts "
                            + sharedStart + "/" + perUserStart);

            // Hold during browsing: user 0's next thumbnail goes before user 10's shared image that came first, and
            // the shared image then gets a fresh run (one switch), never the one with user 0's thumbnails.
            vm = new FakeVm();
            vm.countStarts = true;
            HeldChannel hold = new HeldChannel(thumbOk(8, 8));
            vm.script.add(hold);
            vm.always = thumbOk(8, 8);
            d = decoder(vm, c);
            st = unset(3);
            o = new ArrayList<>();
            Thread p1 = request(d, GuestLink.OP_THUMBNAIL, new byte[] {83}, 0, false, true, "0/mp", st, 0, o);
            Thread.sleep(50);
            Thread s10 = request(d, GuestLink.OP_THUMBNAIL, new byte[] {84}, 10, true, true, "10/sysui", st, 1, o);
            Thread.sleep(20);
            Thread p2 = request(d, GuestLink.OP_THUMBNAIL, new byte[] {85}, 0, false, false, "0/mp", st, 2, o);
            Thread.sleep(20);
            hold.release.countDown();
            p1.join(30000);
            s10.join(30000);
            p2.join(30000);
            check("restarts: another user's shared image waits while a user browses, then a fresh run",
                    allOk(st) && o.equals(java.util.Arrays.asList(0, 2, 1)) && d.switches() == 1
                            && vm.generation == 3, "order " + o + ", switches " + d.switches() + ", statuses "
                            + java.util.Arrays.toString(st));

            // Held at most HOLD_LIMIT_MILLIS, but never beside per-user content of another user: with user 0's large
            // decode still in the VM (two lanes), the shared image waits for it past the hold, then a fresh run.
            vm = new FakeVm();
            vm.countStarts = true;
            vm.lanes = true;
            hold = new HeldChannel(thumbOk(8, 8));
            vm.script.add(hold);
            vm.always = thumbOk(8, 8);
            vm.smallAlways = thumbOk(8, 8);
            d = decoder(vm, c);
            st = unset(2);
            o = new ArrayList<>();
            p1 = request(d, GuestLink.OP_THUMBNAIL, big, 0, false, true, "0/mp", st, 0, o);
            Thread.sleep(50);
            long t0 = clock.get();
            s10 = request(d, GuestLink.OP_THUMBNAIL, new byte[] {86}, 10, true, true, "10/sysui", st, 1, o);
            Thread.sleep(40);
            boolean heldFirst = st[1] == Integer.MIN_VALUE;
            FakeVm vh = vm;
            boolean pastHold = waitFor(() -> clock.get() - t0 > Decoder.HOLD_LIMIT_MILLIS + 1000, 5000);
            boolean waitedForDecode = st[1] == Integer.MIN_VALUE && vh.generation == 2;
            hold.release.countDown();
            p1.join(30000);
            s10.join(30000);
            check("restarts: a shared image is held at most HOLD_LIMIT_MILLIS, then waits for the user's long decode",
                    heldFirst && pastHold && waitedForDecode && allOk(st) && d.switches() == 1 && vm.generation == 3,
                    "held " + heldFirst + ", waited for the decode past the hold " + waitedForDecode + ", switches "
                            + d.switches() + ", VM starts " + vm.generation);

            // Passed over at most once: user 10's shared image after user 0's thumbnail gets a fresh run, so user
            // 0's next thumbnail switches. A user 10 image queued during the (slow) restart has waited past
            // HOLD_MAX_MILLIS when the new run starts, and still waits behind user 0's thumbnails and for
            // HOLD_MAX_MILLIS of the new run, so user 0's thumbnails need no second switch (the phone's cascade,
            // 2026-11-20, measure8 B). Then it gets a fresh run of its own: three switches in all.
            vm = new FakeVm();
            vm.countStarts = true;
            vm.lanes = true;
            vm.always = thumbOk(8, 8);
            vm.smallAlways = thumbOk(8, 8);
            vm.stopMillis = 250; // 2500 ms on the fake clock
            d = decoder(vm, c);
            st = unset(5);
            o = new ArrayList<>();
            request(d, GuestLink.OP_THUMBNAIL, new byte[] {70}, 0, false, true, "0/mp", st, 0, o).join(30000);
            Thread.sleep(300);
            request(d, GuestLink.OP_THUMBNAIL, new byte[] {71}, 10, true, true, "10/sysui", st, 1, o).join(30000);
            Thread q2 = request(d, GuestLink.OP_THUMBNAIL, big, 0, false, true, "0/mp", st, 2, o);
            Thread.sleep(60); // the switch is under way
            Thread w2 = request(d, GuestLink.OP_THUMBNAIL, new byte[] {72}, 10, true, true, "10/sysui", st, 3, o);
            q2.join(30000);
            Thread.sleep(20);
            Thread q3 = request(d, GuestLink.OP_THUMBNAIL, new byte[] {73}, 0, false, true, "0/mp", st, 4, o);
            q3.join(30000);
            w2.join(30000);
            check("restarts: a thumbnail that waited for a switch is not passed over again",
                    allOk(st) && d.switches() == 3 && o.indexOf(2) < o.indexOf(3) && o.indexOf(4) < o.indexOf(3),
                    "order " + o + ", switches " + d.switches() + ", statuses " + java.util.Arrays.toString(st));

            // Clean when idle: the run took shared images of users 0 and 10, it restarts at the next idle moment, the
            // VM is up again at once, and user 0's next per-user request needs no switch. Not again.
            Decoder.sLimits = limits(Long.MAX_VALUE / 4, Integer.MAX_VALUE, 60000);
            vm = new FakeVm();
            vm.countStarts = true;
            vm.answerPings = true;
            vm.always = thumbOk(8, 8);
            d = decoder(vm, c);
            st = unset(5);
            o = new ArrayList<>();
            request(d, GuestLink.OP_THUMBNAIL, new byte[] {87}, 0, true, true, "0/sysui", st, 0, o).join(30000);
            Thread.sleep(300);
            request(d, GuestLink.OP_THUMBNAIL, new byte[] {88}, 10, true, true, "10/sysui", st, 1, o).join(30000);
            Decoder dd = d;
            FakeVm vv = vm;
            int g0 = vm.generation;
            boolean cleaned = waitFor(() -> dd.idleRestarts()[0] == 1, 5000);
            boolean warm = waitFor(() -> vv.generation == g0 + 1 && vv.isRunning(), 3000);
            request(d, GuestLink.OP_THUMBNAIL, new byte[] {89}, 0, false, true, "0/mp", st, 2, o).join(30000);
            int after = lastStart();
            Thread.sleep(300);
            request(d, GuestLink.OP_THUMBNAIL, new byte[] {90}, 0, true, true, "0/sysui", st, 3, o).join(30000);
            Thread.sleep(1500); // idle again, within the gap
            int cleans = d.idleRestarts()[0];
            check("restarts: a run with two users' shared images restarts when idle, warm, once",
                    allOk(java.util.Arrays.copyOf(st, 4)) && cleaned && warm && after == g0 + 1 && d.switches() == 0
                            && cleans == 1, "cleaned " + cleaned + ", warm " + warm + ", next request in start "
                            + after + ", switches " + d.switches() + ", clean restarts " + cleans);

            // Recycle: a run that took recycleImages images restarts when idle, even with one user.
            Decoder.sLimits = limits(Long.MAX_VALUE / 4, 3, 1000);
            vm = new FakeVm();
            vm.countStarts = true;
            vm.answerPings = true;
            vm.always = thumbOk(8, 8);
            d = decoder(vm, c);
            st = unset(5);
            o = new ArrayList<>();
            for (int i = 0; i < 4; i++) {
                request(d, GuestLink.OP_THUMBNAIL, new byte[] {(byte) (91 + i)}, 0, false, false, "0/mp", st, i, o)
                        .join(30000);
            }
            Decoder d2 = d;
            int g1 = vm.generation;
            boolean recycled = waitFor(() -> d2.idleRestarts()[1] == 1, 5000);
            request(d, GuestLink.OP_THUMBNAIL, new byte[] {95}, 0, false, true, "0/mp", st, 4, o).join(30000);
            check("restarts: a run is recycled when idle after its image limit", allOk(st) && recycled
                    && d.idleRestarts()[0] == 0 && lastStart() == g1 + 1 && d.switches() == 0, "recycled " + recycled
                    + ", next request in start " + lastStart() + ", restarts " + java.util.Arrays.toString(
                    d.idleRestarts()));

            // Recycle by age: one image, then the run grows old.
            Decoder.sLimits = limits(4000, Integer.MAX_VALUE, 1000);
            vm = new FakeVm();
            vm.countStarts = true;
            vm.answerPings = true;
            vm.always = thumbOk(8, 8);
            d = decoder(vm, c);
            st = unset(1);
            request(d, GuestLink.OP_THUMBNAIL, new byte[] {96}, 0, false, true, "0/mp", st, 0, o).join(30000);
            Decoder d3 = d;
            check("restarts: a run is recycled when idle after its age limit", st[0] == GuestLink.OK
                    && waitFor(() -> d3.idleRestarts()[1] == 1, 5000), "restarts "
                    + java.util.Arrays.toString(d.idleRestarts()));

            // Early switch: Files of user 10 opens while the run holds user 0: the switch starts at once, the VM is up
            // for user 10's first thumbnail, which needs no switch of its own. Not while user 0 waits on a request,
            // and nothing to do for the run's own user.
            Decoder.sLimits = NO_IDLE_RESTARTS;
            vm = new FakeVm();
            vm.countStarts = true;
            vm.answerPings = true;
            vm.always = thumbOk(8, 8);
            d = decoder(vm, c);
            st = unset(2);
            request(d, GuestLink.OP_THUMBNAIL, new byte[] {97}, 0, false, true, "0/mp", st, 0, o).join(30000);
            d.prepare(0);
            boolean none = d.earlySwitches() == 0;
            d.prepare(10);
            Decoder d4 = d;
            FakeVm v4 = vm;
            int g2 = vm.generation;
            boolean early = waitFor(() -> d4.earlySwitches() == 1 && v4.generation == g2 + 1 && v4.isRunning(), 3000);
            request(d, GuestLink.OP_THUMBNAIL, new byte[] {98}, 10, false, true, "10/mp", st, 1, o).join(30000);
            check("restarts: Files opening for another user switches early, the VM up for its first thumbnail",
                    allOk(st) && none && early && lastStart() == g2 + 1 && d.switches() == 0, "early " + early
                            + ", own user none " + none + ", next request in start " + lastStart() + ", switches "
                            + d.switches());

            vm = new FakeVm();
            vm.countStarts = true;
            hold = new HeldChannel(thumbOk(8, 8));
            vm.script.add(hold);
            vm.always = thumbOk(8, 8);
            d = decoder(vm, c);
            st = unset(1);
            p1 = request(d, GuestLink.OP_THUMBNAIL, new byte[] {99}, 0, false, true, "0/mp", st, 0, o);
            Thread.sleep(50);
            d.prepare(10);
            boolean notWhileWaiting = d.earlySwitches() == 0;
            hold.release.countDown();
            p1.join(30000);
            check("restarts: no early switch while another user waits on a request", notWhileWaiting
                    && st[0] == GuestLink.OK, "early switches " + d.earlySwitches());

            // A run kept for the user Files opened for (its hint): another user's background work waits while that
            // user browses, a request another user waits on claims the run without a restart.
            vm = new FakeVm();
            vm.countStarts = true;
            vm.always = thumbOk(8, 8);
            d = decoder(vm, c);
            st = unset(2);
            o = new ArrayList<>();
            d.prepare(10);
            Thread bg = request(d, GuestLink.OP_THUMBNAIL, new byte[] {60}, 0, false, false, "0/scan", st, 0, o);
            Thread.sleep(50);
            boolean bgWaited = st[0] == Integer.MIN_VALUE;
            request(d, GuestLink.OP_THUMBNAIL, new byte[] {61}, 10, false, true, "10/mp", st, 1, o).join(30000);
            bg.join(30000);
            check("restarts: a run kept for a user's hint is not taken by another user's background work",
                    allOk(st) && bgWaited && o.equals(java.util.Arrays.asList(1, 0)) && d.earlySwitches() == 0
                            && d.switches() == 1, "background waited " + bgWaited + ", order " + o + ", switches "
                            + d.switches());
            vm = new FakeVm();
            vm.countStarts = true;
            vm.always = thumbOk(8, 8);
            d = decoder(vm, c);
            st = unset(1);
            d.prepare(10);
            request(d, GuestLink.OP_THUMBNAIL, new byte[] {62}, 0, false, true, "0/mp", st, 0, o).join(30000);
            check("restarts: a request another user waits on claims a kept run without a restart",
                    st[0] == GuestLink.OK && d.switches() == 0 && d.earlySwitches() == 0 && vm.stops == 0,
                    "switches " + d.switches() + ", stops " + vm.stops);

            // Poison: an image alone in the VM when the VM ended on its own is refused at once (nothing sent), for
            // its own user only: user 10's copy still goes to the VM. With another request in the VM, one end does
            // not do it.
            vm = new FakeVm();
            vm.countStarts = true;
            vm.script.add(new DyingChannel(vm, null));
            vm.always = probeOk();
            d = decoder(vm, c);
            byte[] killer = {66, 66, 66};
            st = unset(3);
            o = new ArrayList<>();
            request(d, GuestLink.OP_PROBE, killer, 0, false, true, "0/mp", st, 0, o).join(30000);
            clock.addAndGet(Decoder.BACKOFF_MIN + 1);
            int linksBefore = vm.links;
            long before = System.nanoTime();
            request(d, GuestLink.OP_PROBE, killer, 0, false, true, "0/mp", st, 1, o).join(30000);
            long refusedMs = (System.nanoTime() - before) / 1000000;
            boolean nothingSent = vm.links == linksBefore;
            request(d, GuestLink.OP_PROBE, killer, 10, false, true, "10/mp", st, 2, o).join(30000);
            check("restarts: an image that brought the VM down is refused at once, for its own user only",
                    st[0] == Decoder.UNAVAILABLE && st[1] == Decoder.UNAVAILABLE && nothingSent
                            && st[2] == GuestLink.OK && idleHeld(d) == 0, java.util.Arrays.toString(st) + ", nothing sent "
                            + nothingSent + ", refused in " + refusedMs + " ms");
            clock.addAndGet(Decoder.POISON_MILLIS + 1);
            int[] again = unset(1);
            request(d, GuestLink.OP_PROBE, killer, 0, false, true, "0/mp", again, 0, o).join(30000);
            check("restarts: the refusal ends after POISON_MILLIS", again[0] == GuestLink.OK, "status " + again[0]);

            vm = new FakeVm();
            vm.countStarts = true;
            vm.lanes = true;
            java.util.concurrent.CountDownLatch die = new java.util.concurrent.CountDownLatch(1);
            vm.script.add(new DyingChannel(vm, die));
            vm.smallScript.add(new DyingChannel(vm, die));
            vm.always = probeOk();
            vm.smallAlways = probeOk();
            d = decoder(vm, c);
            st = unset(4);
            o = new ArrayList<>();
            Thread a1 = request(d, GuestLink.OP_PROBE, big, 0, false, true, "0/a", st, 0, o);
            Thread a2 = request(d, GuestLink.OP_PROBE, new byte[] {67}, 0, false, true, "0/b", st, 1, o);
            Thread.sleep(100);
            die.countDown();
            a1.join(30000);
            a2.join(30000);
            clock.addAndGet(Decoder.BACKOFF_MIN * 4);
            linksBefore = vm.links + vm.smallLinks;
            request(d, GuestLink.OP_PROBE, new byte[] {67}, 0, false, true, "0/b", st, 2, o).join(30000);
            check("restarts: with another request in the VM, one end of the VM refuses nothing",
                    st[0] == Decoder.UNAVAILABLE && st[1] == Decoder.UNAVAILABLE && st[2] == GuestLink.OK
                            && vm.links + vm.smallLinks > linksBefore, java.util.Arrays.toString(st));

            // Worker deaths count per owner user: user 0's two strikes make the file INVALID for user 0 only.
            vm = new FakeVm();
            d = decoder(vm, c);
            vm.script.add(new FakeChannel(failure(GuestLink.INTERNAL)));
            vm.script.add(new FakeChannel(failure(GuestLink.INTERNAL)));
            vm.script.add(new FakeChannel(failure(GuestLink.INTERNAL)));
            st = unset(3);
            request(d, GuestLink.OP_PROBE, new byte[] {68}, 0, false, true, "0/a", st, 0, o).join(30000);
            request(d, GuestLink.OP_PROBE, new byte[] {68}, 0, false, true, "0/a", st, 1, o).join(30000);
            request(d, GuestLink.OP_PROBE, new byte[] {68}, 10, false, true, "10/a", st, 2, o).join(30000);
            check("restarts: worker strikes count per owner user", st[0] == Decoder.UNAVAILABLE
                    && st[1] == GuestLink.INVALID && st[2] == Decoder.UNAVAILABLE, java.util.Arrays.toString(st));

            String broken = perUserAfterOther();
            check("restarts: per-user content never follows another user's image in a VM start", broken == null,
                    broken == null ? SENT.size() + " requests sent" : broken);
        } finally {
            ticker.interrupt();
            Decoder.sAllSentForTest = null;
            Decoder.sLimits = Decoder.DEFAULT_LIMITS;
        }
    }

    static void decoderChecks() throws Exception {
        java.util.concurrent.atomic.AtomicLong clock = new java.util.concurrent.atomic.AtomicLong(1000);
        Scheduler.Clock c = clock::get;

        // A kept connection that died before saying anything: connected again once, no stop, no strike.
        FakeVm vm = new FakeVm();
        vm.nextReused = true;
        vm.script.add(new FakeChannel(new byte[0]));
        vm.script.add(new FakeChannel(probeOk()));
        Decoder d = new Decoder(vm, c);
        Decoder.Request r = probe(d, new byte[] {1, 2, 3}, "a");
        check("decoder: a dead kept link is tried once more", r.status == GuestLink.OK && vm.links == 2 && vm.drops == 1
                && vm.stops == 0 && idleHeld(d) == 0, "status " + r.status + ", links " + vm.links + ", stops " + vm.stops);

        // A fresh connection that breaks: the VM is stopped and the image is refused at once for a while (nothing
        // sent), alone in the VM. A failure of the VM is no verdict on the file: a second break after that time is
        // refused for that time again, never a lasting INVALID, and once it is over the file is sent again.
        vm = new FakeVm();
        vm.always = new byte[0];
        d = new Decoder(vm, c);
        byte[] file = {4, 5, 6};
        Decoder.Request r1 = probe(d, file, "a");
        clock.addAndGet(Decoder.BACKOFF_MIN + 1);
        int linksPoisoned = vm.links;
        Decoder.Request r2 = probe(d, file, "a");
        boolean refusedAtOnce = r2.status == Decoder.UNAVAILABLE && vm.links == linksPoisoned;
        clock.addAndGet(Decoder.POISON_MILLIS + 1);
        Decoder.Request r2b = probe(d, file, "a");
        int linksBefore = vm.links;
        Decoder.Request r3 = probe(d, file, "a");
        boolean refusedAgain = r3.status == Decoder.UNAVAILABLE && vm.links == linksBefore;
        clock.addAndGet(Decoder.POISON_MILLIS + 1);
        vm.always = probeOk();
        Decoder.Request r4 = probe(d, file, "a");
        check("decoder: a broken fresh link is refused at once for a while, never a lasting verdict on the file",
                r1.status == Decoder.UNAVAILABLE && refusedAtOnce && r2b.status == Decoder.UNAVAILABLE && refusedAgain
                        && r4.status == GuestLink.OK && vm.stops >= 2 && idleHeld(d) == 0,
                r1.status + " " + r2.status + " (at once " + refusedAtOnce + ") " + r2b.status + " " + r3.status
                        + " (at once " + refusedAgain + ") " + r4.status + ", stops " + vm.stops);

        // A worker that died on the file (a strike) and a VM that ended during it: one of each is no INVALID. The
        // VM's end refuses the image for its while, then the file is sent again.
        vm = new FakeVm();
        d = new Decoder(vm, c);
        byte[] mixed = {4, 5, 7};
        vm.script.add(new FakeChannel(failure(GuestLink.INTERNAL)));
        Decoder.Request m1 = probe(d, mixed, "a");
        vm.script.add(new DyingChannel(vm, null));
        clock.addAndGet(Decoder.BACKOFF_MIN * 4);
        Decoder.Request m2 = probe(d, mixed, "a");
        clock.addAndGet(Decoder.POISON_MILLIS + 1);
        vm.always = probeOk();
        Decoder.Request m3 = probe(d, mixed, "a");
        check("decoder: a worker's death and the VM's end on one file are no INVALID",
                m1.status == Decoder.UNAVAILABLE && m2.status == Decoder.UNAVAILABLE && m3.status == GuestLink.OK
                        && idleHeld(d) == 0, m1.status + " " + m2.status + " " + m3.status);

        // Workers that died (INTERNAL) twice: a strike each, INVALID. BUSY twice: never a strike.
        vm = new FakeVm();
        d = new Decoder(vm, c);
        vm.script.add(new FakeChannel(failure(GuestLink.INTERNAL)));
        vm.script.add(new FakeChannel(failure(GuestLink.INTERNAL)));
        Decoder.Request i1 = probe(d, new byte[] {7}, "a");
        Decoder.Request i2 = probe(d, new byte[] {7}, "a");
        vm.script.add(new FakeChannel(failure(GuestLink.BUSY)));
        vm.script.add(new FakeChannel(failure(GuestLink.BUSY)));
        vm.script.add(new FakeChannel(probeOk()));
        Decoder.Request b1 = probe(d, new byte[] {8}, "a");
        Decoder.Request b2 = probe(d, new byte[] {8}, "a");
        Decoder.Request b3 = probe(d, new byte[] {8}, "a");
        check("decoder: INTERNAL twice is INVALID, BUSY never a strike", i1.status == Decoder.UNAVAILABLE
                && i2.status == GuestLink.INVALID && b1.status == Decoder.UNAVAILABLE && b2.status == Decoder.UNAVAILABLE
                && b3.status == GuestLink.OK && vm.stops == 0 && idleHeld(d) == 0,
                i1.status + " " + i2.status + " / " + b1.status + " " + b2.status + " " + b3.status);

        // A late BUSY after the pixels: also no strike, and the pixel budget goes back.
        vm = new FakeVm();
        d = new Decoder(vm, c);
        byte[] lateBusy = cat(reply(GuestLink.REPLY_MAGIC, 0, 1, 8, 8, 0, 256), new byte[256], end(GuestLink.BUSY));
        vm.script.add(new FakeChannel(lateBusy));
        vm.script.add(new FakeChannel(lateBusy));
        vm.script.add(new FakeChannel(thumbOk(8, 8)));
        Decoder.Request l1 = thumb(d, new byte[] {9}, 8, "a");
        Decoder.Request l2 = thumb(d, new byte[] {9}, 8, "a");
        Decoder.Request l3 = thumb(d, new byte[] {9}, 8, "a");
        check("decoder: a late BUSY is no strike and frees its pixels", l1.status == Decoder.UNAVAILABLE
                && l2.status == Decoder.UNAVAILABLE && l3.status == GuestLink.OK && idleHeld(d) == 0,
                l1.status + " " + l2.status + " " + l3.status + ", held " + d.held());

        // The caller's file fails while sent: no stop, no strike, again and again.
        vm = new FakeVm();
        vm.always = thumbOk(4, 4);
        d = new Decoder(vm, c);
        byte[] digest = new byte[32];
        Decoder.Request s1 = streamed(d, new FakeSource(1 << 20, true, null), digest, "a");
        Decoder.Request s2 = streamed(d, new FakeSource(1 << 20, true, null), digest, "a");
        Decoder.Request s3 = streamed(d, new FakeSource(1 << 20, true, null), digest, "a");
        check("decoder: a source failure is no stop and no strike", s1.status == Decoder.UNAVAILABLE
                && s2.status == Decoder.UNAVAILABLE && s3.status == Decoder.UNAVAILABLE && vm.stops == 0,
                s1.status + " " + s2.status + " " + s3.status + ", stops " + vm.stops);

        // A streamed file that changed between hash and send: answered, but never cached under the old digest.
        vm = new FakeVm();
        vm.always = thumbOk(4, 4);
        d = new Decoder(vm, c);
        byte[] other = new byte[32];
        other[0] = 1;
        Decoder.Request c1 = streamed(d, new FakeSource(1 << 20, false, other), digest, "a");
        vm.always = thumbOk(4, 4);
        Decoder.Request c2 = streamed(d, new FakeSource(1 << 20, false, other), digest, "a");
        check("decoder: a changed file is not cached", c1.status == GuestLink.OK && c2.status == GuestLink.OK
                && vm.links == 2, "links " + vm.links);

        // N2: a lane's large input and its large answer, one after the other: the input goes when the reply begins.
        vm = new FakeVm();
        int w = 4096, h = 2048; // 32 MiB of pixels, as large as an answer gets
        vm.always = cat(reply(GuestLink.REPLY_MAGIC, 0, 1, w, h, 0, w * h * 4), new byte[w * h * 4], end(0));
        d = new Decoder(vm, c);
        Decoder.Request big = thumb(d, new byte[GuestLink.MAX_BUFFERED_BYTES], 4096, "big");
        check("decoder: 32 MiB in, 32 MiB out on one lane", big.status == GuestLink.OK && idleHeld(d) == 0,
                "status " + big.status + ", held " + d.held());

        // A hook with input (the self-test's leak scan) sends its bytes to the VM, as a decode does. It was sent
        // without them once, and the scan in the phone VM could not run ("found 2").
        vm = new FakeVm();
        java.io.ByteArrayOutputStream hookSent = new java.io.ByteArrayOutputStream();
        vm.always = new GuestLink.Channel() {
            private final FakeChannel mReply = new FakeChannel(thumbOk(1, 1));

            @Override public int read(byte[] b, int off, int len, long deadline) {
                return mReply.read(b, off, len, deadline);
            }

            @Override public void write(byte[] b, int off, int len, long deadline) {
                hookSent.write(b, off, len);
            }

            @Override public void close() {}
        };
        d = new Decoder(vm, c);
        byte[] marker = "LKscanmarker".getBytes();
        Decoder.Request hookRun = d.run(new Decoder.Request(GuestLink.OP_HOOK, 6, 0, marker, marker.length, 0,
                "selftest", true, FAR).forUser(0));
        byte[] sentBytes = hookSent.toByteArray();
        check("decoder: a hook sends its input", hookRun.status == GuestLink.OK
                && new String(sentBytes, java.nio.charset.StandardCharsets.ISO_8859_1).contains("LKscanmarker"),
                "status " + hookRun.status + ", " + sentBytes.length + " bytes sent");

        // Fairness: busy lanes leave room for the next, and a lane gets at most half of what the others leave.
        d = new Decoder(new FakeVm(), c);
        boolean h1 = d.reserve("h1", Decoder.MAX_LANE_BYTES);
        boolean h2 = d.reserve("h2", Decoder.MAX_LANE_BYTES);
        boolean h3big = d.reserve("h3", Decoder.MAX_LANE_BYTES);
        boolean h3 = d.reserve("h3", (Decoder.MAX_HELD_BYTES - 2 * Decoder.MAX_LANE_BYTES) / 2);
        boolean small = d.reserve("h4", 1 << 20);
        check("decoder: the lane share is fair", h1 && h2 && !h3big && h3 && small, h1 + " " + h2 + " " + h3big + " "
                + h3 + " " + small);
        d.release("h1", Decoder.MAX_LANE_BYTES);
        d.release("h2", Decoder.MAX_LANE_BYTES);
        d.release("h3", (Decoder.MAX_HELD_BYTES - 2 * Decoder.MAX_LANE_BYTES) / 2);
        d.release("h4", 1 << 20);

        // No room for the pixels: drained, "try later", no strike, nothing held.
        vm = new FakeVm();
        vm.always = cat(reply(GuestLink.REPLY_MAGIC, 0, 1, 2048, 2048, 0, 2048 * 2048 * 4), new byte[2048 * 2048 * 4],
                end(0));
        d = new Decoder(vm, c);
        long third = (Decoder.MAX_HELD_BYTES - 2 * Decoder.MAX_LANE_BYTES) / 2;
        d.reserve("h1", Decoder.MAX_LANE_BYTES);
        d.reserve("h2", Decoder.MAX_LANE_BYTES);
        d.reserve("h3", third);
        Decoder.Request nb1 = thumb(d, new byte[] {10}, 2048, "y");
        Decoder.Request nb2 = thumb(d, new byte[] {10}, 2048, "y");
        long hogs = 2 * Decoder.MAX_LANE_BYTES + third;
        check("decoder: no budget for the pixels is NO_ROOM and no strike", nb1.status == Decoder.NO_ROOM
                && nb2.status == Decoder.NO_ROOM && d.held() == hogs && vm.stops == 0
                && d.refusals()[Decoder.FOR_REPLY] == 2, nb1.status + " " + nb2.status + ", held " + d.held()
                + ", refusals " + java.util.Arrays.toString(d.refusals()));
        d.release("h1", Decoder.MAX_LANE_BYTES);
        d.release("h2", Decoder.MAX_LANE_BYTES);
        d.release("h3", third);
        // Room again: the same file is decoded, not refused from a cache.
        Decoder.Request nb3 = thumb(d, new byte[] {10}, 2048, "y");
        check("decoder: NO_ROOM is not cached", nb3.status == GuestLink.OK && idleHeld(d) == 0,
                "status " + nb3.status + ", held " + d.held());

        // The largest HDR reply the link takes fits an empty lane, so NO_ROOM always passes: a full-size base and the
        // largest gain map are served. A larger gain map breaks the link instead of being refused for good.
        int bw = 4096, bh = GuestLink.MAX_PIXELS / bw;
        vm = new FakeVm();
        vm.script.add(hdrReply(bw, bh, bw / 2, bh / 2));
        vm.script.add(hdrReply(bw, bh, bw, bh));
        d = new Decoder(vm, c);
        Decoder.Request hdr = thumb(d, new byte[] {11}, bw, "z");
        Decoder.Request tooBig = thumb(d, new byte[] {12}, bw, "z");
        check("decoder: the largest HDR reply fits an empty lane", hdr.status == GuestLink.OK
                && hdr.answer.gainWidth == bw / 2 && tooBig.status != Decoder.NO_ROOM && vm.stops == 1,
                "status " + hdr.status + " then " + tooBig.status + ", stops " + vm.stops);
        hdr.answer = null;
        tooBig.answer = null;

        // The small lane's worker decodes at most a megapixel (larger sources go on to the big lane), and its input
        // stays held for that. A reply above a megapixel from the small lane breaks the link, before any budget check:
        // the largest HDR reply with the retained input, and a base just over a megapixel.
        for (boolean largest : new boolean[] {true, false}) {
            vm = new FakeVm();
            vm.lanes = true;
            vm.smallScript.add(largest ? hdrReply(bw, bh, bw / 2, bh / 2) : thumbOk(1025, 1024));
            vm.smallAlways = thumbOk(8, 8);
            vm.always = thumbOk(8, 8);
            d = new Decoder(vm, c);
            Decoder.Request over = thumb(d, new byte[GuestLink.SMALL_INPUT_BYTES], bw, "s");
            int stops = vm.stops;
            over.answer = null;
            check("decoder: a small-lane reply above a megapixel breaks the link" + (largest ? ", the largest HDR one"
                    : ", a plain one"), over.status == Decoder.UNAVAILABLE && stops == 1 && idleHeld(d) == 0,
                    "status " + over.status + ", stops " + stops + ", held " + d.held());
        }

        // BIG_LANE from the big lane breaks the link, also in the trailer after pixels the budget had no room for.
        vm = new FakeVm();
        vm.always = cat(reply(GuestLink.REPLY_MAGIC, 0, 1, 2048, 2048, 0, 2048 * 2048 * 4), new byte[2048 * 2048 * 4],
                end(GuestLink.BIG_LANE));
        d = new Decoder(vm, c);
        d.reserve("h1", Decoder.MAX_LANE_BYTES);
        d.reserve("h2", Decoder.MAX_LANE_BYTES);
        d.reserve("h3", third);
        Decoder.Request bigLaneEnd = thumb(d, new byte[] {15}, 2048, "y");
        check("decoder: a refused reply's BIG_LANE trailer from the big lane breaks the link",
                bigLaneEnd.status == Decoder.UNAVAILABLE && vm.stops == 1, "status " + bigLaneEnd.status + ", stops "
                + vm.stops);

        // A late HDR failure (zeros where the gain block was promised, the verdict in the trailer) is the file's
        // answer: the VM stays, and the next request goes to the same VM start.
        vm = new FakeVm();
        vm.script.add(cat(reply(GuestLink.REPLY_MAGIC, 0, 1, 2, 1, 0, 8 + GuestLink.GAIN_BLOCK_BYTES + 4), new byte[8],
                new byte[GuestLink.GAIN_BLOCK_BYTES + 4], end(GuestLink.INVALID)));
        vm.script.add(thumbOk(2, 1));
        d = new Decoder(vm, c);
        Decoder.Request lateGain = thumb(d, new byte[] {13}, 2, "w");
        Decoder.Request afterIt = thumb(d, new byte[] {14}, 2, "w");
        check("decoder: a late HDR failure keeps the VM", lateGain.status == GuestLink.INVALID
                && afterIt.status == GuestLink.OK && vm.stops == 0 && vm.generation == 1,
                "status " + lateGain.status + " then " + afterIt.status + ", stops " + vm.stops);

        // A refusal is counted per kind and logged with its lane, the bytes asked and the bytes held, at most once
        // per REFUSAL_LOG_MILLIS, and the next line counts what was left out.
        java.util.List<String> lines = new java.util.concurrent.CopyOnWriteArrayList<>();
        android.util.Log.sWarnings = (tag, msg) -> {
            if (msg.startsWith("no room")) lines.add(msg);
        };
        try {
            d = new Decoder(new FakeVm(), c);
            String lane = "10/com.example.pictures";
            boolean full = d.reserve(lane, Decoder.MAX_LANE_BYTES, Decoder.FOR_INPUT);
            boolean in1 = d.reserve(lane, 4096, Decoder.FOR_INPUT);
            boolean in2 = d.reserve(lane, 8192, Decoder.FOR_INPUT);
            d.refused(Decoder.FOR_HANDLE, "uid:10123/user:10", 64, "the caller holds 16 decoded images");
            int quiet = lines.size();
            clock.addAndGet(Decoder.REFUSAL_LOG_MILLIS);
            boolean reply = d.reserve(lane, 1 << 20);
            int[] n = d.refusals();
            String first = lines.isEmpty() ? "" : lines.get(0);
            String last = lines.isEmpty() ? "" : lines.get(lines.size() - 1);
            check("decoder: refusals are counted per kind and logged at most once per period", full && !in1 && !in2
                    && !reply && n[Decoder.FOR_INPUT] == 2 && n[Decoder.FOR_REPLY] == 1 && n[Decoder.FOR_HANDLE] == 1
                    && quiet == 1 && lines.size() == 2
                    && first.equals("no room for the input of lane " + lane + ": 4096 bytes asked, the lane holds "
                            + Decoder.MAX_LANE_BYTES + ", all lanes " + Decoder.MAX_LANE_BYTES + " of "
                            + Decoder.MAX_HELD_BYTES)
                    && last.startsWith("no room for the reply of lane " + lane + ": 1048576 bytes asked")
                    && last.endsWith(", 2 more refused since the last line"),
                    java.util.Arrays.toString(n) + ", lines " + lines);
            d.release(lane, Decoder.MAX_LANE_BYTES);
        } finally {
            android.util.Log.sWarnings = null;
        }

        // N3: the link ends between the pixels and the trailer: the pixel budget goes back.
        vm = new FakeVm();
        byte[] cut = thumbOk(64, 64);
        vm.script.add(new FakeChannel(cut, cut.length - 4));
        d = new Decoder(vm, c);
        Decoder.Request leak = thumb(d, new byte[] {11}, 64, "a");
        check("decoder: a link lost before the trailer leaks no budget", leak.status == Decoder.UNAVAILABLE
                && idleHeld(d) == 0 && vm.stops == 1, "status " + leak.status + ", held " + d.held());

        // A test holds the VM down: stopped, nothing linked, unavailable, and no backoff afterwards.
        vm = new FakeVm();
        vm.held = true;
        vm.always = probeOk();
        d = new Decoder(vm, c);
        Decoder.Request hd = probe(d, new byte[] {12}, "a");
        vm.held = false;
        Decoder.Request after = probe(d, new byte[] {12}, "a");
        check("decoder: held down is unavailable, then back at once", hd.status == Decoder.UNAVAILABLE
                && vm.stops >= 1 && after.status == GuestLink.OK && vm.links == 1, hd.status + " " + after.status
                + ", links " + vm.links);

        // Two lanes: a small file goes to the small lane, one the VM finds too large there goes on to the big lane,
        // a file over a MiB goes to the big lane at once.
        vm = new FakeVm();
        vm.lanes = true;
        vm.smallAlways = thumbOk(8, 8);
        vm.always = thumbOk(8, 8);
        d = new Decoder(vm, c);
        Decoder.Request sm = thumb(d, new byte[] {20}, 8, "a");
        int bigBefore = vm.links;
        vm.smallAlways = failure(GuestLink.BIG_LANE);
        Decoder.Request on = thumb(d, new byte[] {21}, 8, "a");
        Decoder.Request large = thumb(d, new byte[GuestLink.SMALL_INPUT_BYTES + 1], 8, "a");
        check("decoder: small lane first, BIG_LANE goes on, large inputs straight to the big lane",
                sm.status == GuestLink.OK && bigBefore == 0 && on.status == GuestLink.OK && large.status == GuestLink.OK
                        && vm.smallLinks == 2 && vm.links == 2 && vm.stops == 0 && idleHeld(d) == 0,
                sm.status + " " + on.status + " " + large.status + ", small links " + vm.smallLinks + ", big links "
                        + vm.links + ", held " + d.held());

        // The lanes run side by side: small files are answered while the big lane is held up by a large decode.
        vm = new FakeVm();
        vm.lanes = true;
        HeldChannel slow = new HeldChannel(thumbOk(8, 8));
        vm.script.add(slow);
        vm.smallAlways = thumbOk(8, 8);
        Decoder dl = new Decoder(vm, c);
        Decoder.Request[] bigOne = new Decoder.Request[1];
        Thread t = new Thread(() -> bigOne[0] = thumb(dl, new byte[GuestLink.SMALL_INPUT_BYTES + 1], 8, "b"));
        t.start();
        long t0 = System.nanoTime();
        int smallOk = 0;
        for (int i = 0; i < 20; i++) {
            if (thumb(dl, new byte[] {(byte) (30 + i)}, 8, "c").status == GuestLink.OK) smallOk++;
        }
        long smallMs = (System.nanoTime() - t0) / 1000000;
        boolean bigWaiting = t.isAlive();
        slow.release.countDown();
        t.join(5000);
        check("decoder: small files pass a held big lane", smallOk == 20 && bigWaiting && bigOne[0] != null
                && bigOne[0].status == GuestLink.OK, smallOk + " small in " + smallMs + " ms while the big lane waited");

        // The service's own heap fails while it reads a reply: the connection goes, the VM stays, no strike.
        vm = new FakeVm();
        vm.script.add(new FailingChannel(true));
        vm.script.add(new FailingChannel(true));
        vm.always = probeOk();
        d = new Decoder(vm, c);
        Decoder.Request o1 = probe(d, new byte[] {40}, "a");
        Decoder.Request o2 = probe(d, new byte[] {40}, "a");
        Decoder.Request o3 = probe(d, new byte[] {40}, "a");
        check("decoder: the service's out of memory is no VM restart and no strike", o1.status == Decoder.UNAVAILABLE
                && o2.status == Decoder.UNAVAILABLE && o3.status == GuestLink.OK && vm.stops == 0,
                o1.status + " " + o2.status + " " + o3.status + ", stops " + vm.stops);

        // A deadline missed on the big lane while the small lane still answers: a slow VM, not a broken one.
        vm = new FakeVm();
        vm.lanes = true;
        vm.script.add(new FailingChannel(false));
        vm.always = probeOk();
        vm.smallAlways = cat(reply(GuestLink.REPLY_MAGIC, 0, 0, 0, 0, 0, 0), end(0));
        d = new Decoder(vm, c);
        Decoder.Request laneSlow = probe(d, new byte[GuestLink.SMALL_INPUT_BYTES + 1], "a");
        Decoder.Request late2 = probe(d, new byte[GuestLink.SMALL_INPUT_BYTES + 1], "a");
        check("decoder: a slow lane with the other lane alive is no restart and no strike",
                laneSlow.status == Decoder.UNAVAILABLE && vm.stops == 0 && late2.status == GuestLink.OK,
                laneSlow.status + " " + late2.status + ", stops " + vm.stops + ", drops " + vm.drops);

        // A request whose VM another request stopped meanwhile only lost its connection: no strike.
        vm = new FakeVm();
        vm.script.add(new FailingChannel(false));
        vm.script.add(new FailingChannel(false));
        vm.always = probeOk();
        vm.generationOnRead = true;
        d = new Decoder(vm, c);
        Decoder.Request lost1 = probe(d, new byte[] {41}, "a");
        clock.addAndGet(Decoder.BACKOFF_MIN + 1);
        Decoder.Request lost2 = probe(d, new byte[] {41}, "a");
        Decoder.Request lost3 = probe(d, new byte[] {41}, "a");
        check("decoder: a VM stopped by another request strikes no file", lost1.status == Decoder.UNAVAILABLE
                && lost2.status == Decoder.UNAVAILABLE && lost3.status == GuestLink.OK,
                lost1.status + " " + lost2.status + " " + lost3.status);

        // A late answer is cached: the caller gave up, the next request finds it without the VM.
        vm = new FakeVm();
        HeldChannel late = new HeldChannel(probeOk());
        vm.script.add(late);
        d = new Decoder(vm, c);
        byte[] lf = {42};
        if (!d.reserve("a", lf.length)) throw new IllegalStateException("budget");
        Thread giveUp = new Thread(() -> {
            try {
                Thread.sleep(200);
                clock.addAndGet(10); // the caller's deadline passes, then the VM answers
                Thread.sleep(200);
            } catch (InterruptedException ignored) {
                // done
            }
            late.release.countDown();
        });
        giveUp.start();
        Decoder.Request quick = d.run(new Decoder.Request(GuestLink.OP_PROBE, 0, 0, lf, lf.length, lf.length, "a",
                false, clock.get() + 5).forUser(0));
        giveUp.join();
        Thread.sleep(300); // the worker thread settles the answer
        Decoder.Request again = probe(d, lf, "a");
        boolean fromCache = quick.status == Decoder.UNAVAILABLE && again.status == GuestLink.OK && vm.links == 1;
        check("decoder: a late answer is cached", fromCache, "first " + quick.status + ", links " + vm.links);

        // A VM that does not start: backoff, no link attempt until it ends.
        vm = new FakeVm();
        vm.always = new IOException("VM start: refused");
        d = new Decoder(vm, c);
        Decoder.Request f1 = probe(d, new byte[] {13}, "a");
        Decoder.Request f2 = probe(d, new byte[] {13}, "a");
        int during = vm.links;
        clock.addAndGet(Decoder.BACKOFF_MIN + 1);
        vm.always = probeOk();
        Decoder.Request f3 = probe(d, new byte[] {13}, "a");
        check("decoder: a failed start backs off", f1.status == Decoder.UNAVAILABLE && f2.status == Decoder.UNAVAILABLE
                && during == 1 && f3.status == GuestLink.OK && vm.links == 2 && idleHeld(d) == 0,
                f1.status + " " + f2.status + " " + f3.status + ", links " + vm.links);
    }

    static void brokerChecks(String socket, java.io.File images) throws Exception {
        GuestLink link = new GuestLink(new UnixChannel(socket), false);
        long t;
        GuestLink.Answer ping = link.ping(now() + 5000);
        if (ping.status == GuestLink.OK && ping.extra >= 1) pass("broker ping", ping.extra + " CPUs online");
        else fail("broker ping", show(ping));

        byte[] seed = file(images, "exif-seed.jpg");
        String[][] thumbs = {
            {"photo12.jpg", "1080", "2400", "1080", "810", "0"},
            {"photo12-rot90.jpg", "300", "200", "200", "150", "90"},
            {"photo12.jpg", "64", "64", "64", "48", "0"},
            {"test-rgba.png", "256", "256", "256", "192", "0"},
            {"interlaced.png", "512", "512", "-1", "-1", "0"},
            {"png8mp.png", "1080", "1080", "-1", "-1", "0"},
            {"photo12p.jpg", "1080", "1080", "-1", "-1", "0"},
        };
        for (String[] c : thumbs) {
            byte[] f = file(images, c[0]);
            int bw = Integer.parseInt(c[1]), bh = Integer.parseInt(c[2]);
            t = now();
            GuestLink.Answer a = link.thumbnail(f, f.length, bw, bh, now() + 45000);
            long ms = now() - t;
            boolean ok = a.status == 0 && a.extra == Integer.parseInt(c[5])
                    && (c[3].equals("-1") || (a.width == Integer.parseInt(c[3]) && a.height == Integer.parseInt(c[4])))
                    && broken(a, GuestLink.OP_THUMBNAIL, bw, bh) == null;
            if (ok) pass("broker thumbnail " + c[0] + " in " + bw + "x" + bh, show(a) + ", " + ms + " ms");
            else fail("broker thumbnail " + c[0] + " in " + bw + "x" + bh, show(a) + ", " + ms + " ms");
        }
        for (String big : new String[] {"photo50.jpg", "photo50p.jpg", "photo50n.jpg"}) {
            byte[] f = file(images, big);
            t = now();
            GuestLink.Answer a = link.thumbnail(f, f.length, 1080, 1080, now() + 45000);
            System.out.println("info broker thumbnail " + big + ": " + show(a) + ", " + (now() - t) + " ms");
        }
        byte[] broken = {(byte) 0xff, (byte) 0xd8, (byte) 0xff, 0, 1, 2, 3};
        GuestLink.Answer bad = link.thumbnail(broken, broken.length, 8, 8, now() + 30000);
        if (bad.status == GuestLink.INVALID) pass("broker broken jpeg", ""); else fail("broker broken jpeg", show(bad));
        byte[] text = "hello".getBytes();
        GuestLink.Answer other = link.probe(text, text.length, now() + 30000);
        if (other.status == GuestLink.UNSUPPORTED) pass("broker unsupported", ""); else fail("broker unsupported",
                show(other));

        // The lockdown: seccomp strict entered, and every forbidden call kills the worker (no verdict on a file).
        GuestLink.Answer report = link.hook(4, now() + 30000);
        if (report.status == 0 && report.pixels[0] == 1 && report.pixels[1] == 0) {
            pass("broker lockdown entered", "");
        } else {
            fail("broker lockdown entered", show(report));
        }
        String[] names = {"", "open", "mmap", "spin", "", "fork"};
        for (int hook : new int[] {1, 2, 5, 3}) {
            t = now();
            GuestLink.Answer a = link.hook(hook, now() + 45000);
            long ms = now() - t;
            if (a.status == GuestLink.INTERNAL) pass("broker lockdown kills " + names[hook], ms + " ms");
            else fail("broker lockdown kills " + names[hook], show(a) + ", " + ms + " ms");
        }
        arenaChecks(link, "");
        GuestLink.Answer colours = link.hook(7, now() + 30000);
        if (colours.status == GuestLink.INVALID) pass("broker refuses colours above alpha", "");
        else fail("broker refuses colours above alpha", show(colours));

        // No leak: another request's metadata (its EXIF text, read for the thumbnail) and pixels must not reach the
        // next worker.
        Random rnd = new Random();
        String marker = String.format("LK%010x", rnd.nextLong() & 0xffffffffffL);
        byte[] withMarker = replace(seed, "Holiday shot".getBytes(), marker.getBytes());
        GuestLink.Answer mm = link.thumbnail(withMarker, withMarker.length, 64, 64, now() + 30000);
        java.awt.image.BufferedImage img = new java.awt.image.BufferedImage(32, 1,
                java.awt.image.BufferedImage.TYPE_INT_ARGB);
        byte[] rgba = new byte[32 * 4];
        for (int x = 0; x < 32; x++) {
            int r = rnd.nextInt(256), g = rnd.nextInt(256), b = rnd.nextInt(256);
            img.setRGB(x, 0, 0xff000000 | r << 16 | g << 8 | b);
            rgba[x * 4] = (byte) r;
            rgba[x * 4 + 1] = (byte) g;
            rgba[x * 4 + 2] = (byte) b;
            rgba[x * 4 + 3] = (byte) 255;
        }
        java.io.ByteArrayOutputStream png = new java.io.ByteArrayOutputStream();
        javax.imageio.ImageIO.write(img, "png", png);
        byte[] pngBytes = png.toByteArray();
        GuestLink.Answer px = link.thumbnail(pngBytes, pngBytes.length, 64, 64, now() + 30000);
        boolean sent = mm.status == 0 && px.status == 0 && java.util.Arrays.equals(px.pixels, rgba);
        GuestLink.Answer scanMeta = link.hook(6, marker.getBytes(), marker.length(), now() + 30000);
        GuestLink.Answer scanPixels = link.hook(6, rgba, rgba.length, now() + 30000);
        // A text of the VM program itself, in every worker's memory (the phone VM's workers did not hold the reply
        // magic before their reply).
        byte[] dsr = "/proc/self/maps".getBytes();
        GuestLink.Answer control = link.hook(6, dsr, dsr.length, now() + 30000);
        if (sent && scanMeta.status == 0 && scanMeta.pixels[0] == 0 && scanPixels.status == 0
                && scanPixels.pixels[0] == 0 && control.status == 0 && control.pixels[0] == 1) {
            pass("broker no leak between requests", "metadata and pixels markers not found by the next worker ("
                    + (scanMeta.pixels[1] & 0xff) + " regions scanned), the control found");
        } else {
            fail("broker no leak between requests", "sent " + sent + " meta " + show(scanMeta) + " found "
                    + (scanMeta.pixels != null ? scanMeta.pixels[0] : -1) + " pixels " + show(scanPixels) + " found "
                    + (scanPixels.pixels != null ? scanPixels.pixels[0] : -1) + " control " + show(control));
        }
        formatChecks(link, images);
        regionChecks(link, images);
        gainRegionChecks(link);
        frameWindowChecks(link);
        mirrorChecks(link, images);
        link.close();
        // The broker serves the next connection.
        GuestLink again = new GuestLink(new UnixChannel(socket), false);
        GuestLink.Answer p2 = again.ping(now() + 5000);
        if (p2.status == 0) pass("broker second connection", ""); else fail("broker second connection", show(p2));
        again.close();
        smallLaneChecks(socket + ".small", images);
        decoderBrokerChecks(socket);
    }

    /**
     * Regions (OP_REGION) against Java's own decoders (ImageIO, which never turns by EXIF, as Android's region decoder):
     * the size Android's region decoder gives, and its pixels from ImageIO's whole image (androidReference), compared
     * by the mean difference of every channel (JPEG decoders round differently, and the DCT's scaling is taken as the
     * mean of its blocks, so a few levels for JPEG, none for PNG). Tile times of a 50 MP photo, and a region outside
     * the image refused.
     */
    /**
     * Gain pixels from the real VM program: the whole gain image at the base's scale (OP_GAINMAP), regions of it
     * clipped to it (OP_GAIN_REGION: a one-row and a one-column region give its stored size, as the gate asks them),
     * greyscale gain images marked, and a region outside the gain image refused.
     */
    static void gainRegionChecks(GuestLink link) throws Exception {
        for (boolean grey : new boolean[] {true, false}) {
            byte[] f = ultraHdr(640, 480, 320, 240, new byte[0], grey);
            String what = "broker gain " + (grey ? "grey" : "colour") + " ";
            GuestLink.Answer whole = link.gainmap(f, f.length, 640, 480, now() + 30000);
            check(what + "whole at the base's scale", whole.status == GuestLink.OK && whole.width == 320
                    && whole.height == 240 && whole.gainMono == grey, show(whole) + " grey " + whole.gainMono);
            GuestLink.Answer half = link.gainmap(f, f.length, 320, 240, now() + 30000);
            check(what + "whole at half the base's scale", half.status == GuestLink.OK && half.width == 160
                    && half.height == 120, show(half));
            GuestLink.Answer row = link.gainRegion(f, f.length, 0, 0, 640, 1, 1, now() + 30000);
            GuestLink.Answer column = link.gainRegion(f, f.length, 0, 0, 1, 480, 1, now() + 30000);
            check(what + "edges clipped to the gain image", row.status == GuestLink.OK && row.width == 320
                    && row.height == 1 && column.status == GuestLink.OK && column.width == 1 && column.height == 240
                    && row.gainMono == grey && column.gainMono == grey, show(row) + ", " + show(column));
            GuestLink.Answer part = link.gainRegion(f, f.length, 100, 50, 200, 100, 2, now() + 30000);
            boolean same = part.status == GuestLink.OK && part.width == 100 && part.height == 50;
            for (int i = 0; same && i < part.pixels.length; i += 4) {
                same = part.pixels[i + 3] == (byte) 255
                        && (!grey || (part.pixels[i] == part.pixels[i + 1] && part.pixels[i] == part.pixels[i + 2]));
            }
            check(what + "region sampled by 2, opaque" + (grey ? ", R = G = B" : ""), same, show(part));
            GuestLink.Answer outside = link.gainRegion(f, f.length, 320, 0, 10, 10, 1, now() + 30000);
            check(what + "region outside the gain image refused", outside.status == GuestLink.INVALID,
                    show(outside));
        }
        byte[] plain = jpegOf(new java.awt.image.BufferedImage(64, 64, java.awt.image.BufferedImage.TYPE_INT_RGB));
        GuestLink.Answer none = link.gainRegion(plain, plain.length, 0, 0, 64, 1, 1, now() + 30000);
        check("broker gain region of a JPEG without a gain map refused", none.status == GuestLink.INVALID,
                show(none));
    }

    // An animated GIF of n frames of w x h, frame i a solid colour that names it (red i % 256, green i / 256).
    static byte[] animatedGif(int w, int h, int n) throws IOException {
        javax.imageio.ImageWriter writer = javax.imageio.ImageIO.getImageWritersByFormatName("gif").next();
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        try (javax.imageio.stream.ImageOutputStream ios = javax.imageio.ImageIO.createImageOutputStream(out)) {
            writer.setOutput(ios);
            writer.prepareWriteSequence(null);
            for (int i = 0; i < n; i++) {
                java.awt.image.BufferedImage frame = new java.awt.image.BufferedImage(w, h,
                        java.awt.image.BufferedImage.TYPE_INT_RGB);
                java.awt.Graphics2D g = frame.createGraphics();
                g.setColor(new java.awt.Color(i % 256, i / 256, 0));
                g.fillRect(0, 0, w, h);
                g.dispose();
                javax.imageio.metadata.IIOMetadata meta = writer.getDefaultImageMetadata(
                        javax.imageio.ImageTypeSpecifier.createFromRenderedImage(frame), null);
                String format = meta.getNativeMetadataFormatName();
                javax.imageio.metadata.IIOMetadataNode root =
                        (javax.imageio.metadata.IIOMetadataNode) meta.getAsTree(format);
                javax.imageio.metadata.IIOMetadataNode control = new javax.imageio.metadata.IIOMetadataNode(
                        "GraphicControlExtension");
                control.setAttribute("disposalMethod", "none");
                control.setAttribute("userInputFlag", "FALSE");
                control.setAttribute("transparentColorFlag", "FALSE");
                control.setAttribute("delayTime", "4");
                control.setAttribute("transparentColorIndex", "0");
                root.appendChild(control);
                meta.setFromTree(format, root);
                writer.writeToSequence(new javax.imageio.IIOImage(frame, null, meta), null);
            }
            writer.endWriteSequence();
        }
        return out.toByteArray();
    }

    /**
     * Windows of frames from the real VM program: the frames asked for (each names its index by its colour), the
     * echo and total, the last window short, every window at the same size, past the end refused.
     */
    static void frameWindowChecks(GuestLink link) throws Exception {
        byte[] gif = animatedGif(64, 48, 300);
        GuestLink.Answer all = link.frames(gif, gif.length, 64, 48, now() + 30000);
        check("broker frames: every frame of 300", all.status == GuestLink.OK && all.extra == 300, show(all));
        for (int[] c : new int[][] {{0, 40}, {100, 50}, {280, 50}, {299, 1}}) {
            GuestLink.Answer a = link.frames(gif, gif.length, 64, 48, c[0], c[1], now() + 30000);
            int n = Math.min(c[1], 300 - c[0]);
            boolean named = a.status == GuestLink.OK && a.pixels != null;
            for (int i = 0; named && i < n; i++) {
                int at = i * 64 * 48 * 4;
                int index = c[0] + i;
                named = Math.abs((a.pixels[at] & 255) - index % 256) <= 2 && Math.abs((a.pixels[at + 1] & 255) - index / 256) <= 2;
            }
            check("broker frames: window " + c[0] + "+" + c[1], named && a.extra == n && a.width == 64
                    && a.height == 48 && a.firstFrame == c[0] && a.totalFrames == 300 && a.durations.length == n
                    && a.durations[0] == 40, show(a) + " first " + a.firstFrame + " total " + a.totalFrames);
        }
        GuestLink.Answer past = link.frames(gif, gif.length, 64, 48, 300, 4, now() + 30000);
        check("broker frames: a window past the end refused", past.status == GuestLink.INVALID, show(past));
        // A long animation at full size: its windows are not scaled to fit every frame in one reply.
        byte[] big = animatedGif(640, 480, 120);
        GuestLink.Answer bigAll = link.frames(big, big.length, 640, 480, now() + 30000);
        GuestLink.Answer bigWindow = link.frames(big, big.length, 640, 480, 100, 120, now() + 30000);
        check("broker frames: windows of a long animation keep the full size", bigWindow.status == GuestLink.OK
                && bigWindow.width == 640 && bigWindow.height == 480 && bigWindow.extra == 20
                && bigAll.status == GuestLink.OK && bigAll.width < 640, show(bigWindow) + ", every frame " + show(bigAll));
        // Past the every-frame limit: a window of a 9000-frame animation, its frames named by their colour.
        byte[] longGif = animatedGif(4, 4, 9000);
        GuestLink.Answer late = link.frames(longGif, longGif.length, 4, 4, 8990, 10, now() + 60000);
        boolean lateNamed = late.status == GuestLink.OK && late.extra == 10 && late.totalFrames == 9000;
        for (int i = 0; lateNamed && i < 10; i++) {
            int index = 8990 + i, at = i * 4 * 4 * 4;
            lateNamed = Math.abs((late.pixels[at] & 255) - index % 256) <= 2
                    && Math.abs((late.pixels[at + 1] & 255) - index / 256) <= 2;
        }
        check("broker frames: a late window of 9000 frames", lateNamed, show(late) + " total " + late.totalFrames);
        // A frame above 8 MiPix at full size, in bands: the first band and the last, rows of the same frame.
        byte[] huge = animatedGif(4096, 2304, 3);
        int rows = GuestLink.framesBandRows(4096);
        GuestLink.Answer top = link.frames(huge, huge.length, 4096, 2304, 1, 1, 1, now() + 60000);
        GuestLink.Answer rest = link.frames(huge, huge.length, 4096, 2304, 1, 1, rows + 1, now() + 60000);
        check("broker frames: bands of a 4096x2304 frame at full size", top.status == GuestLink.OK
                && top.width == 4096 && top.height == rows && top.frameHeight == 2304 && rest.status == GuestLink.OK
                && rest.height == 2304 - rows && rest.frameHeight == 2304 && (top.pixels[0] & 255) == 1
                && (rest.pixels[0] & 255) == 1, show(top) + ", " + show(rest));
        GuestLink.Answer pastBand = link.frames(huge, huge.length, 4096, 2304, 1, 1, 2305, now() + 60000);
        check("broker frames: a band below the frame refused", pastBand.status == GuestLink.INVALID, show(pastBand));
    }

    static void regionChecks(GuestLink link, java.io.File images) throws Exception {
        String[][] cases = {
            {"photo12.jpg", "1000", "800", "512", "384", "1", "4"},
            {"photo12.jpg", "0", "0", "1600", "1200", "2", "6"},
            {"photo12.jpg", "301", "203", "2048", "1536", "4", "6"},
            {"photo12.jpg", "3", "5", "800", "600", "2", "4"},
            {"photo12-rot90.jpg", "10", "10", "100", "80", "1", "4"},
            {"photo12p.jpg", "700", "500", "640", "480", "1", "4"},
            {"photo12.jpg", "1801", "1201", "599", "399", "2", "4"},
            {"photo12.jpg", "7", "9", "333", "251", "3", "4"},
            {"photo12.jpg", "40", "60", "961", "641", "6", "4"},
            {"test-rgba.png", "16", "32", "100", "64", "1", "1"},
            {"interlaced.png", "33", "17", "200", "150", "2", "1"},
            {"interlaced.png", "3", "5", "101", "77", "3", "1"},
            {"png8mp.png", "500", "500", "700", "300", "1", "1"},
            {"png8mp.png", "501", "301", "699", "299", "4", "1"},
        };
        for (String[] c : cases) {
            byte[] f = file(images, c[0]);
            int left = Integer.parseInt(c[1]), top = Integer.parseInt(c[2]);
            int width = Integer.parseInt(c[3]), height = Integer.parseInt(c[4]), sample = Integer.parseInt(c[5]);
            double tolerance = Double.parseDouble(c[6]);
            String what = "broker region " + c[0] + " " + left + "," + top + " " + width + "x" + height + " /" + sample;
            long t = now();
            GuestLink.Answer a = link.region(f, f.length, left, top, width, height, sample, now() + 45000);
            long ms = now() - t;
            java.awt.image.BufferedImage whole = javax.imageio.ImageIO.read(new java.io.ByteArrayInputStream(f));
            if (whole == null) {
                fail(what, "no reference decoder for " + c[0]);
                continue;
            }
            int[] size = new int[2];
            int[] want = androidReference(whole, c[0].endsWith(".jpg"), left, top, width, height, sample, size);
            int ow = size[0], oh = size[1];
            if (a.status != GuestLink.OK || a.extra != 0 || a.width != ow || a.height != oh
                    || a.pixels == null || a.pixels.length != ow * oh * 4) {
                fail(what, show(a) + ", Android's size " + ow + "x" + oh + ", " + ms + " ms");
                continue;
            }
            double diff = meanDiff(a.pixels, want);
            if (diff <= tolerance) pass(what, "mean difference " + String.format("%.2f", diff) + ", " + ms + " ms");
            else fail(what, "mean difference " + String.format("%.2f", diff) + " above " + tolerance);
        }
        // Tiles of a 50 MP photo at full detail, as a cropper pans: each answered within its time.
        byte[] big = file(images, "photo50.jpg");
        long worst = 0, total = 0;
        int tiles = 0;
        boolean ok = true;
        for (int y = 0; y < 3; y++) {
            for (int x = 0; x < 3; x++) {
                long t = now();
                GuestLink.Answer a = link.region(big, big.length, 1000 + x * 2000, 1000 + y * 1500, 512, 512, 1,
                        now() + 45000);
                long ms = now() - t;
                ok &= a.status == GuestLink.OK && a.width == 512 && a.height == 512;
                worst = Math.max(worst, ms);
                total += ms;
                tiles++;
            }
        }
        if (ok) pass("broker region tiles of photo50.jpg", tiles + " tiles of 512x512, mean " + total / tiles
                + " ms, worst " + worst + " ms");
        else fail("broker region tiles of photo50.jpg", tiles + " tiles");
        byte[] png = file(images, "test-rgba.png");
        GuestLink.Answer outside = link.region(png, png.length, 60000, 0, 10, 10, 1, now() + 30000);
        if (outside.status == GuestLink.INVALID) pass("broker region outside the image", "");
        else fail("broker region outside the image", show(outside));
    }

    /**
     * EXIF orientations of photo12.jpg: a thumbnail reports the rotation (ExifInterface's) and whether its pixels were
     * mirrored, mirrored pixels are the stored ones left to right, and a region is never turned or mirrored.
     */
    static void mirrorChecks(GuestLink link, java.io.File images) throws Exception {
        byte[] photo = file(images, "photo12.jpg");
        int[][] cases = {{1, 0, 0}, {2, 0, 1}, {3, 180, 0}, {4, 180, 1}, {5, 270, 1}, {6, 90, 0}, {7, 90, 1}, {8, 270, 0}};
        GuestLink.Answer plain = link.thumbnail(photo, photo.length, 256, 256, now() + 45000);
        for (int[] c : cases) {
            byte[] f = withOrientation(photo, c[0]);
            String what = "broker thumbnail orientation " + c[0];
            GuestLink.Answer a = link.thumbnail(f, f.length, 256, 256, now() + 45000);
            if (a.status != GuestLink.OK || a.extra != c[1] || a.mirrored != (c[2] == 1)) {
                fail(what, show(a) + " mirrored " + a.mirrored);
                continue;
            }
            if (c[0] == 2) {
                // Left to right: each row of the plain thumbnail backwards.
                boolean same = plain.status == GuestLink.OK && plain.width == a.width && plain.height == a.height;
                long diff = 0;
                for (int y = 0; same && y < a.height; y++) {
                    for (int x = 0; x < a.width; x++) {
                        for (int ch = 0; ch < 4; ch++) {
                            diff += Math.abs((a.pixels[(y * a.width + x) * 4 + ch] & 0xff)
                                    - (plain.pixels[(y * a.width + a.width - 1 - x) * 4 + ch] & 0xff));
                        }
                    }
                }
                double mean = same ? (double) diff / (a.width * a.height * 4) : -1;
                if (!same || mean > 1) {
                    fail(what, "not the plain thumbnail mirrored: mean difference " + mean);
                    continue;
                }
            }
            pass(what, "rotation " + a.extra + (a.mirrored ? ", mirrored" : ""));
        }
        byte[] mirrored = withOrientation(photo, 5);
        GuestLink.Answer r = link.region(mirrored, mirrored.length, 0, 0, 512, 256, 2, now() + 45000);
        if (r.status == GuestLink.OK && r.extra == 0 && !r.mirrored && r.width == 256 && r.height == 128) {
            pass("broker region of a mirrored file as stored", "");
        } else {
            fail("broker region of a mirrored file as stored", show(r));
        }
    }

    // A JPEG with an EXIF segment holding only its orientation, put right after the start of image.
    static byte[] withOrientation(byte[] jpeg, int orientation) {
        byte[] exif = {
            (byte) 0xff, (byte) 0xe1, 0, 0x22, 'E', 'x', 'i', 'f', 0, 0,
            'M', 'M', 0, 0x2a, 0, 0, 0, 8,
            0, 1,
            0x01, 0x12, 0, 3, 0, 0, 0, 1, 0, (byte) orientation, 0, 0,
            0, 0, 0, 0,
        };
        byte[] out = new byte[jpeg.length + exif.length];
        System.arraycopy(jpeg, 0, out, 0, 2);
        System.arraycopy(exif, 0, out, 2, exif.length);
        System.arraycopy(jpeg, 2, out, 2 + exif.length, jpeg.length - 2);
        return out;
    }

    // Android's region (skia::BitmapRegionDecoder over SkSampledCodec) of whole, premultiplied RGBA, and its size in
    // size[0] and size[1]: a JPEG scaled by its DCT by the factor Skia picks for the sample size (here the mean of each
    // block of the full image), then every step-th pixel from the middle of each step. A whole image keeps the scaled
    // image's size sampled, a part is rounded down.
    static int[] androidReference(java.awt.image.BufferedImage whole, boolean jpeg, int left, int top, int width,
            int height, int sample, int[] size) {
        int fw = whole.getWidth(), fh = whole.getHeight();
        int n = !jpeg ? 1 : sample == 2 || sample == 4 || sample == 8 ? sample : sample % 8 == 0 ? 8
                : sample % 4 == 0 ? 4 : sample % 2 == 0 ? 2 : 1;
        int nw = (fw + n - 1) / n, nh = (fh + n - 1) / n;
        boolean all = left == 0 && top == 0 && width == fw && height == fh;
        int sx = all ? 0 : left / n, sy = all ? 0 : top / n;
        int sw = all ? nw : sampled(width, n), sh = all ? nh : sampled(height, n);
        int ow = all ? sampled(nw, sample / n) : sampled(width, sample);
        int oh = all ? sampled(nh, sample / n) : sampled(height, sample);
        int stepX = sw / ow, stepY = sh / oh;
        size[0] = ow;
        size[1] = oh;
        int[] out = new int[ow * oh * 4];
        for (int oy = 0; oy < oh; oy++) {
            int ny = sy + stepY / 2 + oy * stepY;
            for (int ox = 0; ox < ow; ox++) {
                int nx = sx + stepX / 2 + ox * stepX;
                double[] sum = new double[4];
                int count = 0;
                for (int y = ny * n; y < Math.min(fh, (ny + 1) * n); y++) {
                    for (int x = nx * n; x < Math.min(fw, (nx + 1) * n); x++) {
                        int argb = whole.getRGB(x, y);
                        int al = argb >>> 24;
                        sum[0] += ((argb >> 16) & 0xff) * al / 255.0;
                        sum[1] += ((argb >> 8) & 0xff) * al / 255.0;
                        sum[2] += (argb & 0xff) * al / 255.0;
                        sum[3] += al;
                        count++;
                    }
                }
                for (int ch = 0; ch < 4; ch++) out[(oy * ow + ox) * 4 + ch] = (int) Math.round(sum[ch] / count);
            }
        }
        return out;
    }

    // SkCodecPriv::GetSampledDimension: rounded down, at least 1.
    static int sampled(int n, int sample) {
        return sample > n ? 1 : n / sample;
    }

    static double meanDiff(byte[] pixels, int[] reference) {
        double total = 0;
        for (int i = 0; i < pixels.length; i++) total += Math.abs((pixels[i] & 0xff) - reference[i]);
        return total / pixels.length;
    }

    /** Decoder.Vm over the host program's two brokers. stop() drops the links, the next link() is a new generation. */
    static final class BrokerVm implements Decoder.Vm {
        private final String mSocket;
        private final GuestLink[] mLinks = new GuestLink[2];
        private final boolean[] mReused = new boolean[2];
        private boolean mStopped;
        int generation = 1;
        int stops;

        BrokerVm(String socket) {
            mSocket = socket;
        }

        @Override public synchronized int generation() {
            return generation;
        }

        @Override public synchronized Decoder.Connection link(boolean small, long deadline) throws IOException {
            if (mStopped) {
                mStopped = false;
                generation++;
            }
            int lane = small ? 1 : 0;
            mReused[lane] = mLinks[lane] != null && !mLinks[lane].isBroken();
            if (!mReused[lane]) mLinks[lane] = new GuestLink(new UnixChannel(small ? mSocket + ".small" : mSocket), small);
            return new Decoder.Connection(mLinks[lane], generation, mReused[lane]);
        }

        @Override public synchronized boolean probe(boolean small, int expected, long deadline) throws IOException {
            if (mStopped || generation != expected) return false;
            link(small, deadline).link.ping(deadline);
            return !mStopped && generation == expected;
        }

        @Override public synchronized void stop() {
            stops++;
            mStopped = true;
            dropLink(false);
            dropLink(true);
        }

        @Override public synchronized void stop(int generation) {
            if (generation == this.generation) stop();
        }

        @Override public synchronized boolean isRunning() {
            return !mStopped;
        }

        @Override public synchronized void dropLink(boolean small, Decoder.Connection connection) {
            if (generation == connection.generation && mLinks[small ? 1 : 0] == connection.link) dropLink(small);
        }

        private synchronized void dropLink(boolean small) {
            GuestLink l = mLinks[small ? 1 : 0];
            if (l != null) l.close();
            mLinks[small ? 1 : 0] = null;
        }

        @Override public boolean lanes() {
            return true;
        }

        @Override public String cpus() {
            return "host";
        }

        @Override public String lastError() {
            return "";
        }

        @Override public boolean heldDown() {
            return false;
        }

        @Override public boolean endedOnItsOwn(int generation, long waitMillis) {
            return false;
        }
    }

    static byte[] jpegOf(java.awt.image.BufferedImage im) throws IOException {
        java.io.ByteArrayOutputStream o = new java.io.ByteArrayOutputStream();
        if (!javax.imageio.ImageIO.write(im, "jpg", o)) throw new IOException("no JPEG writer");
        return o.toByteArray();
    }

    static byte[] segment(int marker, byte[] payload) {
        int n = payload.length + 2;
        return cat(new byte[] {(byte) 0xff, (byte) marker, (byte) (n >> 8), (byte) n}, payload);
    }

    static byte[] xmp(String description) {
        return ("http://ns.adobe.com/xap/1.0/\0<x:xmpmeta xmlns:x=\"adobe:ns:meta/\"><rdf:RDF xmlns:rdf="
                + "\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\"><rdf:Description xmlns:hdrgm="
                + "\"http://ns.adobe.com/hdr-gain-map/1.0/\" hdrgm:Version=\"1.0\"" + description
                + "/></rdf:RDF></x:xmpmeta>").getBytes(java.nio.charset.StandardCharsets.ISO_8859_1);
    }

    // MPF: a TIFF header and one IFD with the version, the image count and two entries, the second the gain map at
    // an offset from the TIFF header.
    static byte[] mpf(int primaryLen, int gainOffset, int gainLen) {
        ByteBuffer m = ByteBuffer.allocate(4 + 8 + 2 + 3 * 12 + 4 + 32).order(ByteOrder.LITTLE_ENDIAN);
        m.put("MPF\0II*\0".getBytes(java.nio.charset.StandardCharsets.ISO_8859_1)).putInt(8).putShort((short) 3);
        m.putShort((short) 0xb000).putShort((short) 7).putInt(4).put("0100".getBytes());
        m.putShort((short) 0xb001).putShort((short) 4).putInt(1).putInt(2);
        m.putShort((short) 0xb002).putShort((short) 7).putInt(32).putInt(8 + 2 + 3 * 12 + 4).putInt(0);
        m.putInt(0x030000).putInt(primaryLen).putInt(0).putInt(0);
        m.putInt(0).putInt(gainLen).putInt(gainOffset).putInt(0);
        return m.array();
    }

    /**
     * An Ultra HDR JPEG as vm/gainmap.cpp reads one: a w x h photo whose MPF directory lists a gw x gh grey gain map
     * with hdrgm XMP, and extra segments in the photo's header.
     */
    static byte[] ultraHdr(int w, int h, int gw, int gh, byte[] extra) throws IOException {
        return ultraHdr(w, h, gw, gh, extra, true);
    }

    // As above, with a colour gain map unless grey.
    static byte[] ultraHdr(int w, int h, int gw, int gh, byte[] extra, boolean grey) throws IOException {
        java.awt.image.BufferedImage photo = new java.awt.image.BufferedImage(w, h,
                java.awt.image.BufferedImage.TYPE_INT_RGB);
        for (int y = 0; y < h; y++) {
            for (int x = 0; x < w; x++) photo.setRGB(x, y, (x * 255 / w) << 16 | (y * 255 / h) << 8 | 128);
        }
        java.awt.image.BufferedImage map = new java.awt.image.BufferedImage(gw, gh, grey
                ? java.awt.image.BufferedImage.TYPE_BYTE_GRAY : java.awt.image.BufferedImage.TYPE_INT_RGB);
        for (int y = 0; y < gh; y++) {
            for (int x = 0; x < gw; x++) {
                int v = (x + y) * 255 / (gw + gh);
                if (grey) map.getRaster().setSample(x, y, 0, v);
                else map.setRGB(x, y, v << 16 | (255 - v) << 8 | 128);
            }
        }
        byte[] g = jpegOf(map);
        byte[] gain = cat(java.util.Arrays.copyOf(g, 2),
                segment(0xe1, xmp(" hdrgm:GainMapMax=\"2.5\" hdrgm:HDRCapacityMax=\"2.5\"")),
                java.util.Arrays.copyOfRange(g, 2, g.length));
        byte[] b = jpegOf(photo);
        byte[] head = cat(java.util.Arrays.copyOf(b, 2), segment(0xe1, xmp("")), extra);
        int tiffAt = head.length + 4 + 4;
        int primaryLen = head.length + segment(0xe2, mpf(0, 0, 0)).length + b.length - 2;
        return cat(head, segment(0xe2, mpf(primaryLen, primaryLen - tiffAt, gain.length)),
                java.util.Arrays.copyOfRange(b, 2, b.length), gain);
    }

    /**
     * Decoder over the real VM program: an HDR reply always fits the budget of an empty lane, and an image-local
     * failure keeps the VM.
     */
    static void decoderBrokerChecks(String socket) throws Exception {
        Decoder.Limits limits = Decoder.sLimits;
        Decoder.sLimits = NO_IDLE_RESTARTS;
        try {
            BrokerVm vm = new BrokerVm(socket);
            Decoder d = new Decoder(vm);
            // A full-size gain map is scaled down to the largest one, so base and gain map fit one lane's budget.
            byte[] full = ultraHdr(3072, 2048, 3072, 2048, new byte[0]);
            Decoder.Request r = thumb(d, full, 4096, "0/hdr");
            GuestLink.Answer a = r.answer;
            check("broker decoder: HDR photo with a full-size gain map fits one reply", r.status == GuestLink.OK
                    && a.width == 3072 && a.height == 2048 && a.gainWidth > 0
                    && (long) a.gainWidth * a.gainHeight <= GuestLink.MAX_GAIN_PIXELS && vm.stops == 0,
                    "status " + r.status + (a != null ? ", " + a.width + "x" + a.height + " gain " + a.gainWidth + "x"
                    + a.gainHeight : "") + ", stops " + vm.stops);
            r.answer = null;

            // A worker that fails after its base pixels, where the gain block starts (the test program's hook text):
            // the file's answer, the VM kept, and the next photo decoded in the same VM start.
            byte[] text = "DiamaneOS test: no gain block".getBytes(java.nio.charset.StandardCharsets.ISO_8859_1);
            Decoder.Request late = thumb(d, ultraHdr(640, 480, 160, 120, segment(0xfe, text)), 640, "0/hdr");
            Decoder.Request next = thumb(d, ultraHdr(640, 480, 160, 120, new byte[0]), 640, "0/hdr");
            check("broker decoder: a late HDR failure keeps the VM", late.status == GuestLink.INVALID
                    && next.status == GuestLink.OK && next.answer.gainWidth == 160 && vm.stops == 0
                    && vm.generation() == 1, "status " + late.status + " then " + next.status + ", stops " + vm.stops
                    + ", generation " + vm.generation());
        } finally {
            Decoder.sLimits = limits;
        }
    }

    /**
     * A worker can reach only its own part of the arena: a write at its last byte works, a write just past it kills
     * the worker (a compromised worker cannot take the other lane's memory).
     */
    static void arenaChecks(GuestLink link, String lane) throws IOException {
        GuestLink.Answer inside = link.hook(8, now() + 30000);
        GuestLink.Answer past = link.hook(9, now() + 30000);
        if (inside.status == GuestLink.OK && inside.pixels[0] == 1 && past.status == GuestLink.INTERNAL) {
            pass(lane + "broker worker reaches only its part of the arena", "");
        } else {
            fail(lane + "broker worker reaches only its part of the arena", "inside " + show(inside) + ", past "
                    + show(past) + (past.pixels != null ? " written" : ""));
        }
    }

    /**
     * The real small lane (the host program's second broker, at the socket path and ".small"): icons are answered
     * there, and everything too large or too slow for it is answered BIG_LANE, never as a verdict on the file.
     */
    static void smallLaneChecks(String socket, java.io.File images) throws Exception {
        GuestLink small = new GuestLink(new UnixChannel(socket), true);
        GuestLink.Answer ping = small.ping(now() + 5000);
        if (ping.status == GuestLink.OK) pass("small lane ping", ""); else fail("small lane ping", show(ping));
        byte[] icon = file(images, "test-rgba.png");
        GuestLink.Answer a = small.thumbnail(icon, icon.length, 64, 64, now() + 10000);
        if (a.status == GuestLink.OK && a.width == 64 && broken(a, GuestLink.OP_THUMBNAIL, 64, 64) == null) {
            pass("small lane icon", show(a));
        } else {
            fail("small lane icon", show(a));
        }
        byte[] large = file(images, "photo50.jpg");
        a = small.thumbnail(large, large.length, 64, 64, now() + 10000);
        if (large.length > GuestLink.SMALL_INPUT_BYTES && a.status == GuestLink.BIG_LANE) {
            pass("small lane: input above 1 MiB goes to the big lane", large.length + " bytes");
        } else {
            fail("small lane: input above 1 MiB goes to the big lane", large.length + " bytes, " + show(a));
        }
        byte[] wide = file(images, "gen/heic-single2mp.heic");
        a = small.thumbnail(wide, wide.length, 64, 64, now() + 10000);
        if (a.status == GuestLink.BIG_LANE) pass("small lane: header above 1 MP goes to the big lane", "");
        else fail("small lane: header above 1 MP goes to the big lane", show(a));
        // 1024x768 HEVC: below 1 MP, but the decoder needs more than the small arena.
        byte[] heic = file(images, "gen/heic-singlegray.heic");
        a = small.thumbnail(heic, heic.length, 64, 64, now() + 10000);
        if (a.status == GuestLink.BIG_LANE) pass("small lane: arena short goes to the big lane", "");
        else fail("small lane: arena short goes to the big lane", show(a));
        // A worker that spins: the small lane's CPU limit ends it within seconds, and the big lane takes it.
        long t = now();
        a = small.hook(3, now() + 15000);
        long ms = now() - t;
        if (a.status == GuestLink.BIG_LANE && ms < 4500) pass("small lane: a slow worker goes to the big lane", ms + " ms");
        else fail("small lane: a slow worker goes to the big lane", show(a) + ", " + ms + " ms");
        // Animations always take the big lane.
        byte[] gif = file(images, "r5/anim.gif");
        a = small.frames(gif, gif.length, 64, 64, now() + 10000);
        if (a.status == GuestLink.BIG_LANE) pass("small lane: frames go to the big lane", "");
        else fail("small lane: frames go to the big lane", show(a));
        arenaChecks(small, "small lane ");
        // seccomp's kill stays a kill there too (no detour through the big lane).
        a = small.hook(1, now() + 15000);
        if (a.status == GuestLink.INTERNAL) pass("small lane lockdown kills open", "");
        else fail("small lane lockdown kills open", show(a));
        a = small.thumbnail(icon, icon.length, 64, 64, now() + 10000);
        if (a.status == GuestLink.OK) pass("small lane answers after the limits", "");
        else fail("small lane answers after the limits", show(a));
        small.close();
        // A worker that ignores the small lane's megapixel (a test hook): the broker refuses its reply, no pixels
        // reach the service. The reply is read as it comes, on a connection of its own (a link that allows any size):
        // the small lane serves one connection at a time.
        java.awt.image.BufferedImage over = new java.awt.image.BufferedImage(1200, 1000,
                java.awt.image.BufferedImage.TYPE_BYTE_GRAY);
        byte[] overJpeg = cat(jpegOf(over), "DiamaneOS test: large on the small lane"
                .getBytes(java.nio.charset.StandardCharsets.US_ASCII));
        String overWhat = "small lane: a reply above a megapixel is refused by the broker";
        try (GuestLink asItComes = new GuestLink(new UnixChannel(socket), false)) {
            a = asItComes.thumbnail(overJpeg, overJpeg.length, 4096, 4096, now() + 10000);
            if (a.status == GuestLink.INVALID) pass(overWhat, show(a)); else fail(overWhat, show(a));
        } catch (IOException e) {
            fail(overWhat, e.getMessage());
        }
    }

    /**
     * The format table, images/formats.txt: one check per line, "FILE OP W H STATUS [f=FORMAT] [s=WxH] [x=EXTRA]".
     * OP is probe (with the first MAX_PROBE_BYTES only, as the service sends) or thumb. STATUS is a status number,
     * or "noint": any clean answer but INTERNAL (a worker that died: a crash or a seccomp kill). A file name ending in
     * "/" runs the check on every file of that folder.
     */
    static void formatChecks(GuestLink link, java.io.File images) throws Exception {
        java.io.File table = new java.io.File(images, "formats.txt");
        if (!table.exists()) return;
        for (String line : java.nio.file.Files.readAllLines(table.toPath())) {
            line = line.trim();
            if (line.isEmpty() || line.startsWith("#")) continue;
            String[] t = line.split("\\s+");
            java.util.List<String> files = new java.util.ArrayList<>();
            if (t[0].endsWith("/")) {
                String[] names = new java.io.File(images, t[0]).list();
                java.util.Arrays.sort(names);
                for (String n : names) files.add(t[0] + n);
            } else {
                files.add(t[0]);
            }
            for (String name : files) formatCheck(link, images, name, t);
        }
    }

    static void formatCheck(GuestLink link, java.io.File images, String name, String[] t) throws Exception {
        byte[] f = file(images, name);
        String op = t[1];
        int bw = Integer.parseInt(t[2]), bh = Integer.parseInt(t[3]);
        long start = now();
        GuestLink.Answer a;
        int opCode;
        if (op.equals("probe")) {
            // As the service sends it: the first MiB, a raw camera file whole (up to the buffered cap).
            int len = f.length > 1 << 20 && GuestLink.rawCamera(f, f.length)
                    ? Math.min(f.length, GuestLink.MAX_BUFFERED_BYTES) : Math.min(f.length, 1 << 20);
            a = link.probe(f, len, now() + 45000);
            opCode = GuestLink.OP_PROBE;
        } else if (op.equals("frames")) {
            a = link.frames(f, f.length, bw, bh, now() + 45000);
            opCode = GuestLink.OP_FRAMES;
        } else {
            a = link.thumbnail(f, f.length, bw, bh, now() + 45000);
            opCode = GuestLink.OP_THUMBNAIL;
        }
        long ms = now() - start;
        String why = broken(a, opCode, bw, bh);
        if (t[4].equals("noint")) {
            if (a.status == GuestLink.INTERNAL || a.status == GuestLink.BUSY) why = "status " + a.status;
        } else if (a.status != Integer.parseInt(t[4])) {
            why = "status " + a.status;
        }
        for (int i = 5; i < t.length && why == null && a.status == 0; i++) {
            String[] kv = t[i].split("=", 2);
            switch (kv[0]) {
                case "f": if (a.format != Integer.parseInt(kv[1])) why = "format " + a.format; break;
                case "s": if (!(a.width + "x" + a.height).equals(kv[1])) why = "size " + a.width + "x" + a.height; break;
                case "x": if (a.extra != Integer.parseInt(kv[1])) why = "extra " + a.extra; break;
                case "cs": if (a.colorSpace != Integer.parseInt(kv[1])) why = "colour space " + a.colorSpace; break;
                case "g": if (!(a.gainWidth + "x" + a.gainHeight).equals(kv[1])) {
                        why = "gain map " + a.gainWidth + "x" + a.gainHeight;
                    }
                    break;
                case "n": if (a.extra != Integer.parseInt(kv[1])) why = "frames " + a.extra; break;
                case "l": if (a.loops != Integer.parseInt(kv[1])) why = "loops " + a.loops; break;
                case "d": {
                    StringBuilder ds = new StringBuilder();
                    for (int k = 0; a.durations != null && k < a.durations.length; k++) {
                        ds.append(k == 0 ? "" : ",").append(a.durations[k]);
                    }
                    if (!ds.toString().equals(kv[1])) why = "durations " + ds;
                    break;
                }
                default: why = "bad table key " + kv[0];
            }
        }
        String dump = System.getenv("FORMAT_DUMP");
        if (dump != null && a.status == 0 && a.pixels != null && opCode == GuestLink.OP_FRAMES) {
            // Test runs only: every frame as a PNG (straight alpha), for compare-frames.py.
            int frameBytes = a.width * a.height * 4;
            for (int fi = 0; fi < a.extra; fi++) {
                java.awt.image.BufferedImage img = new java.awt.image.BufferedImage(a.width, a.height,
                        java.awt.image.BufferedImage.TYPE_INT_ARGB);
                for (int i = 0; i < a.width * a.height; i++) {
                    int o = fi * frameBytes + i * 4;
                    int al = a.pixels[o + 3] & 0xff;
                    int[] c = new int[3];
                    for (int k = 0; k < 3; k++) {
                        int v = a.pixels[o + k] & 0xff;
                        c[k] = al == 0 ? 0 : Math.min(255, (v * 255 + al / 2) / al);
                    }
                    img.setRGB(i % a.width, i / a.width, al << 24 | c[0] << 16 | c[1] << 8 | c[2]);
                }
                javax.imageio.ImageIO.write(img, "png", new java.io.File(dump,
                        name.replace('/', '_') + "-" + bw + "x" + bh + "-f" + fi + ".png"));
            }
        } else if (dump != null && a.status == 0 && a.pixels != null) {
            // Test runs only: the thumbnail as a PNG (straight alpha) for comparison with a reference decoder.
            java.awt.image.BufferedImage img = new java.awt.image.BufferedImage(a.width, a.height,
                    java.awt.image.BufferedImage.TYPE_INT_ARGB);
            for (int i = 0; i < a.width * a.height; i++) {
                int al = a.pixels[i * 4 + 3] & 0xff;
                int[] c = new int[3];
                for (int k = 0; k < 3; k++) {
                    int v = a.pixels[i * 4 + k] & 0xff;
                    c[k] = al == 0 ? 0 : Math.min(255, (v * 255 + al / 2) / al);
                }
                img.setRGB(i % a.width, i / a.width, al << 24 | c[0] << 16 | c[1] << 8 | c[2]);
            }
            java.io.File out = new java.io.File(dump, name.replace('/', '_') + "-" + bw + "x" + bh + ".png");
            javax.imageio.ImageIO.write(img, "png", out);
            if (a.gainPixels != null) {
                java.awt.image.BufferedImage gain = new java.awt.image.BufferedImage(a.gainWidth, a.gainHeight,
                        java.awt.image.BufferedImage.TYPE_INT_RGB);
                for (int i = 0; i < a.gainWidth * a.gainHeight; i++) {
                    gain.setRGB(i % a.gainWidth, i / a.gainWidth, (a.gainPixels[i * 4] & 0xff) << 16
                            | (a.gainPixels[i * 4 + 1] & 0xff) << 8 | (a.gainPixels[i * 4 + 2] & 0xff));
                }
                javax.imageio.ImageIO.write(gain, "png", new java.io.File(dump,
                        name.replace('/', '_') + "-" + bw + "x" + bh + "-gain.png"));
            }
        }
        String what = "format " + op + " " + name + (opCode == GuestLink.OP_THUMBNAIL ? " in " + bw + "x" + bh : "");
        if (why == null) pass(what, show(a) + ", " + ms + " ms"); else fail(what, why + ": " + show(a) + ", " + ms + " ms");
    }

    /** {@code file} with a last top-level box that claims far more bytes than follow, as a camera's debug trailer. */
    private static byte[] withTrailer(byte[] file) {
        byte[] text = "QTI Debug Metadata\0".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        java.nio.ByteBuffer out = java.nio.ByteBuffer.allocate(file.length + 8 + text.length);
        out.put(file).putInt(1364478240).put("Debu".getBytes(java.nio.charset.StandardCharsets.US_ASCII)).put(text);
        return out.array();
    }

    /**
     * A box past the end after the image's own boxes (the trailer Qualcomm cameras write after mdat, as in CTS
     * heifimage_10bit.heic) leaves the picture whole: it decodes as without the trailer. A file cut inside mdat, so
     * that the picture's bytes run past the end, is still refused.
     */
    private static void heifTrailers(GuestLink link, java.io.File fixture) throws IOException {
        for (String[] c : new String[][] {{fixture.getName(), "512", "384"}}) {
            byte[] plain = java.nio.file.Files.readAllBytes(fixture.toPath());
            int w = Integer.parseInt(c[1]), h = Integer.parseInt(c[2]);
            GuestLink.Answer base = link.thumbnail(plain, plain.length, w, h, 0, now() + 45000);
            byte[] trailed = withTrailer(plain);
            GuestLink.Answer a = link.thumbnail(trailed, trailed.length, w, h, 0, now() + 45000);
            String what = "heif8 " + c[0] + " with a trailing box past the end decodes as without it";
            if (base.status == GuestLink.OK && a.status == GuestLink.OK && a.width == w && a.height == h
                    && java.util.Arrays.equals(base.pixels, a.pixels)) {
                pass(what, show(a));
            } else {
                fail(what, show(a) + ", without " + show(base));
            }
            byte[] cut = java.util.Arrays.copyOf(plain, plain.length - 16);
            GuestLink.Answer b = link.thumbnail(cut, cut.length, w, h, 0, now() + 45000);
            if (b.status == GuestLink.INVALID) pass("heif8 " + c[0] + " cut inside mdat is refused", show(b));
            else fail("heif8 " + c[0] + " cut inside mdat is refused", show(b) + ", expected INVALID");
        }
    }

    public static void main(String[] args) throws Exception {
        if (args.length == 3 && args[0].equals("heif8")) {
            try (GuestLink link = new GuestLink(new UnixChannel(args[1]), false)) {
                heifTrailers(link, new java.io.File(args[2]));
            }
            System.out.println("DONE pass=" + sPass + " fail=" + sFail);
            System.exit(sFail == 0 ? 0 : 1);
        }
        if (args.length >= 3 && args[0].equals("broker")) {
            brokerChecks(args[1], new java.io.File(args[2]));
            System.out.println("DONE pass=" + sPass + " fail=" + sFail);
            System.exit(sFail == 0 ? 0 : 1);
        }
        int rounds = args.length > 0 ? Integer.parseInt(args[0]) : 3000;
        linkChecks();
        fuzz(rounds);
        schedulerChecks();
        callerChecks();
        rawCameraChecks();
        cacheChecks();
        decoderChecks();
        userChecks();
        restartChecks();
        IsolationChecks.run();
        OwnerChecks.run();
        ExportRunChecks.run();
        ExportChecks.run();
        TurnChecks.run();
        CleanupChecks.run();
        ClaimChecks.run();
        ReadChecks.run();
        AdmissionChecks.run();
        QueueAdmissionChecks.run();
        BudgetChecks.run();
        TransferChecks.run();
        FdChannelChecks.run();
        VmRunsChecks.run();
        GuestVmChecks.run();
        MediaCloneChecks.run();
        HealthChecks.run();
        LaunchChecks.run();
        FutureOutcomeChecks.run();
        LifecycleDiagnosticsChecks.run();
        OnwardDeadlineChecks.run();
        LifecycleChecks.run();
        LinkOpenChecks.run();
        LedgerZeroChecks.run();
        CacheHandoffChecks.run();
        WideReplyChecks.run();
        PartialReplyChecks.run();
        StraightReplyChecks.run();
        CustomColourReplyChecks.run();
        GainReplyChecks.run();
        FrameWindowChecks.run();
        WideHandleChecks.run();
        JpegRowsChecks.run();
        ContractChecks.run();
        System.out.println("DONE pass=" + sPass + " fail=" + sFail + " in " + (System.nanoTime() - T0) / 1000000
                + " ms");
        System.exit(sFail == 0 ? 0 : 1);
    }
}
