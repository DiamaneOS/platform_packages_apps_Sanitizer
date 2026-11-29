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

import java.io.Closeable;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * The Android end of the decoder VM's wire protocol (vm/proto.h). Everything the VM sends is hostile: every header
 * field is range-checked, every length is fixed by the request or by an earlier checked field, and nothing is
 * allocated before its size passed the checks. The only bytes taken without structure are the pixels, whose length
 * the checked header fixes, and they are checked too (no colour channel above alpha).
 *
 * <p>A reply that breaks any rule throws {@link ProtocolException}: the caller drops the link, restarts the VM and
 * answers its own caller with STATUS_UNAVAILABLE. Each call has one total deadline that covers the request and the
 * whole reply.
 */
final class GuestLink implements Closeable {
    static final int PORT = 5685;
    // The small lane beside it (vm/proto.h kSmallPort): files of at most SMALL_INPUT_BYTES whose header declares at
    // most a megapixel, decided in the VM. Anything else it answers BIG_LANE.
    static final int SMALL_PORT = 5686;
    static final int SMALL_INPUT_BYTES = 1 << 20;
    // And whose worker decodes at most a megapixel (vm/proto.h kSmallPixels): a larger reply from it breaks the link,
    // before any budget check, so the small lane's reply and its retained input always fit a lane.
    static final int SMALL_MAX_PIXELS = 1 << 20;

    static final int REQUEST_MAGIC = 0x31305144; // "DQ01"
    static final int REPLY_MAGIC = 0x31305344; // "DS01"
    static final int END_MAGIC = 0x31304544; // "DE01"

    static final int OP_PING = 1;
    static final int OP_FRAMES = 6; // an animation: every frame, its duration and the loop count (vm/proto.h)
    static final int MAX_FRAMES = (32 << 20) / 4096;
    static final int MAX_FRAME_MILLIS = 0xffffff;
    static final int MAX_FRAMES_BYTES = 32 << 20;
    /** A window of frames: loop count, first frame and total count before the frames (vm/proto.h). */
    static final int FRAMES_WINDOW_HEADER = 12;
    /** A window's animation may have this many frames (vm/proto.h kMaxTimelineFrames). */
    static final int MAX_TIMELINE_FRAMES = 1 << 20;
    /** A frame band: the window header and the frame's height (vm/proto.h kFramesBandHeader). */
    static final int FRAMES_BAND_HEADER = 16;
    // Ultra HDR (vm/proto.h kGainBlockBytes): "DSG1", width, height, then GAIN_PARAMS little-endian floats.
    static final int GAIN_PARAMS = 17;
    static final int GAIN_BLOCK_BYTES = 12 + GAIN_PARAMS * 4;
    static final int GAIN_MAGIC = 0x31475344; // "DSG1"
    // A gain map is at most this large (vm/proto.h kMaxGainPixels): the largest reply fits Decoder.MAX_LANE_BYTES.
    static final int MAX_GAIN_PIXELS = 2 << 20;
    static final int OP_PROBE = 2;
    static final int OP_THUMBNAIL = 3;
    static final int OP_HOOK = 5;
    /** A region of the stored image at full detail (vm/proto.h kOpRegion, region_args_ok). */
    static final int OP_REGION = 7;
    static final int OP_GAINMAP = 8;
    /** A region of the gain image, clipped to it (vm/proto.h kOpGainRegion). */
    static final int OP_GAIN_REGION = 9;
    /** In a gain reply's extra: the gain image is greyscale, R = G = B (vm/proto.h kGainMono). */
    static final int GAIN_MONO = 1 << 17;
    /** Every row of a large plain JPEG once (vm/proto.h kOpJpegRows): after its header the rows stay on the link. */
    static final int OP_JPEG_ROWS = 10;
    static final int MAX_REGION_SAMPLE = 64;
    /** With a thumbnail's rotation: its pixels were mirrored left to right before the turn (vm/proto.h kMirrored). */
    static final int MIRRORED = 1 << 16;

    static final int OK = 0;
    static final int UNSUPPORTED = 2;
    static final int INVALID = 3;
    static final int INTERNAL = 4;
    // The worker was stopped for a reason outside the file (the VM ran out of memory, the worker got too little CPU):
    // never a verdict on the file, never a strike. Only on the link: callers see "unavailable".
    static final int BUSY = 5;
    // Small lane only: the file is too large for that lane. Not a verdict: the request goes to the big lane.
    static final int BIG_LANE = 6;
    static final int INCOMPLETE = 7;
    static final int MALFORMED = 8;
    static final int MAX_VM_CPUS = 1024; // a ping's CPU count above this breaks the contract
    // A thumbnail's colour space (vm/proto.h ColorSpace, IDecodeService.COLOR_SPACE_*).
    static final int COLOR_SRGB = 0;
    static final int COLOR_DISPLAY_P3 = 1;
    static final int COLOR_ADOBE_RGB = 2;
    static final int COLOR_PRO_PHOTO_RGB = 3;
    static final int COLOR_BT2020 = 4;
    static final int COLOR_BT2020_HLG = 5;
    static final int COLOR_BT2020_PQ = 6;
    static final int COLOR_LINEAR_SRGB = 7;

    // The contract's FORMAT_* values (IDecodeService), all of which the VM reads.
    static final int FORMAT_JPEG = 1;
    static final int FORMAT_PNG = 2;
    static final int FORMAT_GIF = 3;
    static final int FORMAT_WEBP = 4;
    static final int FORMAT_BMP = 5;
    static final int FORMAT_HEIF = 6;
    static final int FORMAT_AVIF = 7;
    static final int FORMAT_DNG = 8;
    static final int FORMAT_ICO = 9;
    static final int FORMAT_WBMP = 10;

    // vm/proto.h: a JPEG or PNG streams through the VM up to MAX_INPUT_BYTES, any other file is held there while it
    // is decoded, up to MAX_BUFFERED_BYTES (the VM answers INVALID above that).
    static final int MAX_INPUT_BYTES = 256 << 20;
    static final int MAX_BUFFERED_BYTES = 32 << 20;
    static final int MAX_DIMENSION = 65535;
    static final int MAX_PIXELS = 8 << 20;
    static final long MAX_ROWS_PIXELS = 100L << 20; // OP_JPEG_ROWS: more than any caller can hold
    static final int WIDE_PIXELS = 0x100;
    static final int STRAIGHT_PIXELS = 0x200;
    static final int PROBE_METADATA = 1 << 17;
    static final int PROBE_PLAIN_JPEG_HEADER = 1 << 18;
    static final int PROBE_HEIF_TRANSFORM_SHIFT = 19;
    static final int PROBE_HEIF_TRANSFORM_MASK = 15 << PROBE_HEIF_TRANSFORM_SHIFT;

    static final int HEADER_BYTES = 32;
    static final int END_BYTES = 8;

    /**
     * A raw camera file by its start, as the VM program finds one: TIFF-based (DNG and most makers' formats), Olympus,
     * Panasonic and Fujifilm. Its preview, the image Android shows, can lie anywhere in the file.
     */
    static boolean rawCamera(byte[] d, int len) {
        if (len >= 8 && (startsWith(d, "II*\0") || startsWith(d, "MM\0*") || startsWith(d, "IIRO")
                || startsWith(d, "IIRS") || startsWith(d, "MMOR") || startsWith(d, "IIU\0"))) {
            return true;
        }
        return len >= 16 && startsWith(d, "FUJIFILMCCD-RAW ");
    }

    private static boolean startsWith(byte[] d, String magic) {
        if (d.length < magic.length()) return false;
        for (int i = 0; i < magic.length(); i++) {
            if (d[i] != (byte) magic.charAt(i)) return false;
        }
        return true;
    }

    /** The file to send: in memory, or read in pieces as it is sent (a regular file, which is never held whole). */
    interface Source {
        long length();

        /** Back to the start, for a second attempt on a new connection. */
        default void rewind() {}

        /** Fills b[off, off + len) with the next bytes, exactly. Throws if the source ends early or stalls. */
        void readFully(byte[] b, int off, int len, long deadlineMillis) throws IOException;
    }

    static Source source(byte[] file, int len) {
        return new Source() {
            int mAt = 0;

            @Override public long length() {
                return len;
            }

            @Override public void rewind() {
                mAt = 0;
            }

            @Override public void readFully(byte[] b, int off, int n, long deadlineMillis) {
                System.arraycopy(file, mAt, b, off, n);
                mAt += n;
            }
        };
    }

    /** A stream with deadlines: a vsock socket on the phone, a socket pair in the tests. */
    interface Channel extends Closeable {
        /** Reads 1 to len bytes, 0 at the end of the stream. Throws on a passed deadline. */
        int read(byte[] b, int off, int len, long deadlineMillis) throws IOException;

        void write(byte[] b, int off, int len, long deadlineMillis) throws IOException;
    }

    /** The VM broke the protocol or the deadline passed. The link must not be used again. */
    static final class ProtocolException extends IOException {
        ProtocolException(String message) {
            super(message);
        }
    }

    /**
     * The caller's file failed while it was being sent (it shrank, a read failed, its deadline passed). Not the VM's
     * fault: the connection is closed (the VM is mid-request), but the VM is not restarted and nothing is held
     * against the file.
     */
    static final class SourceFailedException extends IOException {
        SourceFailedException(String message) {
            super(message);
        }
    }

    /**
     * The service itself failed during the call (its own heap ran out while it took the reply): not the VM's fault and
     * not the file's. The connection is closed, nothing more.
     */
    static final class HostFailureException extends IOException {
        HostFailureException(String message) {
            super(message);
        }
    }

    /** A clean answer: a status, and for OK the checked values. */
    static final class Answer {
        int status;
        int format;
        int width;
        int height;
        int extra; // probe: animated, thumbnail: rotation
        boolean mirrored; // thumbnail: mirrored left to right before the turn
        boolean gainMono; // gain pixels: a greyscale gain image, every pixel R = G = B
        int pixelFormat;
        int sourceError;
        int bitDepth = 8;
        boolean hasAlpha = true;
        boolean plainJpegHeader;
        int heifTransform;
        int colorSpace; // checked named or custom scalar colour tag
        float[] colorDescription;
        int loops; // frames: how often the animation plays, 0 forever
        int gainWidth, gainHeight; // thumbnail: an Ultra HDR gain map's size, 0 when there is none
        float[] gainParams; // its GAIN_PARAMS values (Android's Gainmap: ratios, gamma, epsilons, display ratios)
        byte[] gainPixels; // its RGBA pixels, alpha 255
        int[] durations; // frames: each frame's time in milliseconds, pixels holds the frames one after another
        int firstFrame, totalFrames; // a window of frames: its first frame and the animation's frame count
        int frameHeight; // a frame band: the whole frame's height
        byte[] pixels; // thumbnail
        long reserved; // budget taken for the pixels, given back by whoever ran the call
        boolean rows; // OP_JPEG_ROWS: the pixels follow on the link, read with rows()
        boolean noBudget; // INTERNAL because the service had no memory for the pixels, not because a worker died

        /** The checked values, for logs and test reports. Never the pixels. */
        @Override
        public String toString() {
            return "Answer{status " + status + ", format " + format + ", " + width + "x" + height + ", extra " + extra
                    + (colorSpace != COLOR_SRGB ? ", colour space " + colorSpace : "")
                    + (pixels != null ? ", " + pixels.length + " pixel bytes" : "")
                    + (noBudget ? ", no budget" : "") + "}";
        }
    }

    /** Memory for the pixels of a reply, taken before they are allocated. */
    interface Budget {
        boolean reserve(String lane, long n);

        void release(String lane, long n);
    }

    private final Channel mChannel;
    private final boolean mSmall; // the small lane's link, the only one that may answer BIG_LANE
    private volatile boolean mBroken;
    private boolean mClosed;
    // Host checks only: a fault before the channel releases its descriptor.
    static volatile Runnable sCloseForTest;
    private boolean mClosedAtEntry;
    private boolean mSentInput; // the complete input of this call reached the channel
    private boolean mReplied; // the last call read at least one byte of a reply
    private boolean mTimedOut; // the last call failed because its deadline passed, not because of what it read
    private Budget mBudget;
    private String mLane = "";
    private Runnable mOnReply;

    /** Pixels are read only within this budget, charged to this lane. Without one, they are read freely (tests). */
    void setBudget(Budget budget, String lane) {
        setBudget(budget, lane, null);
    }

    /**
     * As above, and onReply runs once the reply's header has arrived, before any pixel is reserved: the request's
     * input is no longer needed then (no second attempt follows a reply), so its memory can go first.
     */
    void setBudget(Budget budget, String lane, Runnable onReply) {
        mBudget = budget;
        mLane = lane;
        mOnReply = onReply;
    }

    GuestLink(Channel channel, boolean small) {
        mChannel = channel;
        mSmall = small;
    }

    boolean isBroken() {
        return mBroken;
    }

    synchronized boolean closed() { return mClosed; }

    @Override
    public synchronized void close() {
        mBroken = true;
        if (mClosed) return;
        Runnable fault = sCloseForTest;
        if (fault != null) fault.run();
        try { mChannel.close(); }
        catch (IOException ignored) {}
        mClosed = true;
    }

    Answer ping(long deadlineMillis) throws IOException {
        return call(OP_PING, 0, 0, null, 0, 0, deadlineMillis);
    }

    Answer probe(byte[] file, int len, long deadlineMillis) throws IOException {
        return call(OP_PROBE, 0, 0, file, len, 0, deadlineMillis);
    }

    Answer thumbnail(byte[] file, int len, int maxWidth, int maxHeight, long deadlineMillis) throws IOException {
        return call(OP_THUMBNAIL, maxWidth, maxHeight, file, len, 0, deadlineMillis);
    }

    Answer thumbnail(Source source, int width, int height, int pixelFormat, long deadline) throws IOException {
        if (pixelFormat < 0 || pixelFormat > 2) throw new IllegalArgumentException("pixel format");
        return call(OP_THUMBNAIL, width, height, pixelFormat, 0, 0, source, deadline);
    }

    Answer thumbnail(byte[] file, int len, int width, int height, int pixelFormat, long deadline) throws IOException {
        if (file == null || len < 0 || len > file.length || len > MAX_INPUT_BYTES) throw new IllegalArgumentException("input length");
        return thumbnail(source(file, len), width, height, pixelFormat, deadline);
    }

    /** Any operation, with the file sent from a source in pieces. */
    Answer call(int op, int arg0, int arg1, Source src, long deadlineMillis) throws IOException {
        return call(op, arg0, arg1, src, deadlineMillis, true);
    }

    /** The reply size of a region's side n at a sample size (vm/proto.h region_out). */
    static int regionOut(int n, int sample) {
        return sample < 1 ? 0 : (int) (((long) n + sample - 1) / sample);
    }

    /** The region rules of vm/proto.h region_args_ok. */
    static boolean regionArgsOk(int left, int top, int width, int height, int sample) {
        return width >= 1 && height >= 1 && sample >= 1 && sample <= MAX_REGION_SAMPLE && left >= 0 && top >= 0
                && left < MAX_DIMENSION && top < MAX_DIMENSION && width <= MAX_DIMENSION - left
                && height <= MAX_DIMENSION - top
                && (long) regionOut(width, sample) * regionOut(height, sample) <= MAX_PIXELS;
    }

    /** The size rule of vm/proto.h for OP_JPEG_ROWS: at most MAX_ROWS_PIXELS, so its payload fits a signed length. */
    static boolean rowsSizeOk(int width, int height) {
        return width >= 1 && height >= 1 && width <= MAX_DIMENSION && height <= MAX_DIMENSION
                && (long) width * height <= MAX_ROWS_PIXELS;
    }

    /** Independent gain pixels for the requested stored-base geometry. */
    Answer gainmap(byte[] file, int len, int width, int height, long deadline) throws IOException {
        if (width < 1 || height < 1 || width > MAX_DIMENSION || height > MAX_DIMENSION
                || len < 1 || len > MAX_BUFFERED_BYTES || file == null || len > file.length) {
            throw new IllegalArgumentException("gain map input or box");
        }
        return call(OP_GAINMAP, width, height, 0, 0, 0, source(file, len), deadline);
    }

    /** A region of the gain image at full detail, clipped to it, scaled down by the sample size. */
    Answer gainRegion(byte[] file, int len, int left, int top, int width, int height, int sample, long deadline)
            throws IOException {
        if (!regionArgsOk(left, top, width, height, sample) || len < 1 || len > MAX_BUFFERED_BYTES || file == null
                || len > file.length) {
            throw new IllegalArgumentException("gain region input or box");
        }
        return call(OP_GAIN_REGION, left, top, width, height, sample, source(file, len), deadline);
    }

    /** A region of the stored image at full detail, scaled down by the sample size. */
    Answer region(byte[] file, int len, int left, int top, int width, int height, int sample, long deadlineMillis)
            throws IOException {
        if (len < 0 || len > MAX_INPUT_BYTES || file == null || len > file.length) {
            throw new IllegalArgumentException("input length");
        }
        return region(source(file, len), left, top, width, height, sample, deadlineMillis);
    }

    /** As above, the file sent from a source in pieces. */
    Answer region(Source src, int left, int top, int width, int height, int sample, long deadlineMillis)
            throws IOException {
        if (!regionArgsOk(left, top, width, height, sample)) throw new IllegalArgumentException("region");
        return call(OP_REGION, left, top, width, height, sample, src, deadlineMillis);
    }

    Answer region(Source source, int left, int top, int width, int height, int sample, int pixelFormat,
            long deadline) throws IOException {
        if (!regionArgsOk(left, top, width, height, sample) || pixelFormat < 0 || (pixelFormat > 3 && pixelFormat != 7)) {
            throw new IllegalArgumentException("region format");
        }
        return call(OP_REGION, left, top, width, height, sample | (pixelFormat << 16), source, deadline);
    }

    Answer region(byte[] file, int len, int left, int top, int width, int height, int sample, int pixelFormat,
            long deadline) throws IOException {
        if (file == null || len < 0 || len > file.length || len > MAX_INPUT_BYTES) throw new IllegalArgumentException("input length");
        return region(source(file, len), left, top, width, height, sample, pixelFormat, deadline);
    }

    /** An animation's frames, each fitting maxWidth x maxHeight (GIF and WebP). */
    Answer frames(byte[] file, int len, int maxWidth, int maxHeight, long deadlineMillis) throws IOException {
        return call(OP_FRAMES, maxWidth, maxHeight, file, len, 0, deadlineMillis);
    }

    /** The window of frames from first on (window 0: every frame), see framesWindowCount. */
    Answer frames(byte[] file, int len, int maxWidth, int maxHeight, int first, int window, long deadline)
            throws IOException {
        return frames(file, len, maxWidth, maxHeight, first, window, 0, deadline);
    }

    /** As above, or with band (its top row + 1) the rows of one frame from that top on, see framesBandRows. */
    Answer frames(byte[] file, int len, int maxWidth, int maxHeight, int first, int window, int band,
            long deadline) throws IOException {
        if (window == 0 && band == 0) return frames(file, len, maxWidth, maxHeight, deadline);
        if (first < 0 || first >= MAX_TIMELINE_FRAMES || window < 1 || window > MAX_FRAMES || band < 0
                || band > MAX_DIMENSION || (band != 0 && window != 1) || file == null || len < 0
                || len > file.length || len > MAX_INPUT_BYTES) {
            throw new IllegalArgumentException("frame window");
        }
        return call(OP_FRAMES, maxWidth, maxHeight, first, window, band, source(file, len), deadline);
    }

    /** The rows a frame band of this width holds (vm/proto.h frames_band_rows). */
    static int framesBandRows(int width) {
        return width < 1 ? 0 : Math.max(1, (MAX_FRAMES_BYTES - FRAMES_BAND_HEADER - 4 - 64) / 4 / width);
    }

    /** The frames a window reply holds (vm/proto.h frames_window_count), 0 when it holds none. */
    static int framesWindowCount(int first, int window, int total, long frameBytes, int descriptionBytes) {
        if (first < 0 || first >= total || window < 1
                || descriptionBytes + FRAMES_WINDOW_HEADER + 4 + frameBytes > MAX_FRAMES_BYTES) {
            return 0;
        }
        return (int) Math.min(Math.min(window, total - first),
                (MAX_FRAMES_BYTES - descriptionBytes - FRAMES_WINDOW_HEADER) / (4 + frameBytes));
    }

    /** Test builds only: the VM's test image answers with a 1x1 or 2x1 thumbnail or fails, see vm/decoder_vm.cpp. */
    Answer hook(int hook, long deadlineMillis) throws IOException {
        return call(OP_HOOK, hook, 0, null, 0, 0, deadlineMillis);
    }

    /** Test builds only: a hook with input (the leak scan looks for these bytes). */
    Answer hook(int hook, byte[] input, int len, long deadlineMillis) throws IOException {
        return call(OP_HOOK, hook, 0, input, len, 0, deadlineMillis);
    }

    private Answer call(int op, int arg0, int arg1, byte[] file, int len, int unused, long deadline)
            throws IOException {
        if (len < 0 || len > MAX_INPUT_BYTES || (file == null && len != 0) || (file != null && len > file.length)) {
            throw new IllegalArgumentException("input length");
        }
        return call(op, arg0, arg1, file == null ? source(new byte[0], 0) : source(file, len), deadline, true);
    }

    private static final int PIECE_BYTES = 64 << 10;

    /** Whether the last call got any byte of a reply: when not, a reused connection may simply have been dead. */
    boolean sentInput() { return mSentInput; }

    boolean closedAtEntry() { return mClosedAtEntry; }

    boolean replied() {
        return mReplied;
    }

    /** Whether the last call failed on its deadline (the VM was slow or gone), not on what the VM sent. */
    boolean timedOut() {
        return mTimedOut;
    }

    private Answer call(int op, int arg0, int arg1, Source src, long deadline, boolean unused) throws IOException {
        return call(op, arg0, arg1, 0, 0, 0, src, deadline);
    }

    Answer call(int op, int arg0, int arg1, int arg2, int arg3, int arg4, Source src, long deadline)
            throws IOException {
        mSentInput = false;
        mReplied = false;
        mTimedOut = false;
        mClosedAtEntry = mBroken;
        if (mClosedAtEntry) throw new ProtocolException("link already broken");
        long len = src.length();
        if (len < 0 || len > MAX_INPUT_BYTES) throw new IllegalArgumentException("input length");
        long held = 0; // pixel budget reserved here and not handed over with an answer
        try {
            ByteBuffer rq = ByteBuffer.allocate(HEADER_BYTES).order(ByteOrder.LITTLE_ENDIAN);
            rq.putInt(REQUEST_MAGIC).putInt(op).putInt(arg0).putInt(arg1).putInt((int) len).putInt(arg2).putInt(arg3)
                    .putInt(arg4);
            mChannel.write(rq.array(), 0, HEADER_BYTES, deadline);
            // The file in pieces: a regular file is read as it is sent, never held whole.
            byte[] piece = new byte[(int) Math.min(len, PIECE_BYTES)];
            for (long sent = 0; sent < len; ) {
                int n = (int) Math.min(piece.length, len - sent);
                try {
                    src.readFully(piece, 0, n, deadline);
                } catch (IOException | RuntimeException e) {
                    throw new SourceFailedException(e.getClass().getSimpleName() + ": " + e.getMessage());
                }
                mChannel.write(piece, 0, n, deadline);
                sent += n;
            }

            mSentInput = true;
            ByteBuffer h = readExact(HEADER_BYTES, deadline);
            Answer a = new Answer();
            int magic = h.getInt();
            a.status = h.getInt();
            a.format = h.getInt();
            a.width = h.getInt();
            a.height = h.getInt();
            a.extra = h.getInt();
            int payload = h.getInt();
            final int colorWord = h.getInt();
            a.pixelFormat = ((colorWord & WIDE_PIXELS) != 0 ? 1 : 0)
                    | ((colorWord & STRAIGHT_PIXELS) != 0 ? 2 : 0);
            a.colorSpace = colorWord & ~(WIDE_PIXELS | STRAIGHT_PIXELS);
            final int requestedFormat = op == OP_THUMBNAIL ? arg2 : op == OP_REGION ? arg4 >>> 16 : 0;
            check(a.pixelFormat == 0 || (a.status == OK && (op == OP_THUMBNAIL || op == OP_REGION)),
                    "wide operation");
            check(a.status != OK || a.pixelFormat == (op == OP_REGION && requestedFormat == 7 ? 3 : requestedFormat), "reply pixel format");
            check((a.pixelFormat & 2) == 0 || op == OP_REGION
                    || op == OP_THUMBNAIL && a.pixelFormat == 2 && a.format == FORMAT_WEBP,
                    "straight operation");
            check(magic == REPLY_MAGIC, "reply header");
            // Only successful image replies carry a nondefault named colour tag.
            check(a.colorSpace >= COLOR_SRGB && a.colorSpace <= 8
                    && (a.colorSpace == COLOR_SRGB || (a.status == OK && (op == OP_PROBE
                    || op == OP_THUMBNAIL || op == OP_HOOK || op == OP_FRAMES || op == OP_REGION || op == OP_JPEG_ROWS))),
                    "colour space");
            if (mOnReply != null) {
                Runnable r = mOnReply;
                mOnReply = null;
                r.run();
            }
            if (a.status != OK) {
                check(a.status == UNSUPPORTED || a.status == INVALID || a.status == INTERNAL || a.status == BUSY
                        || a.status == BIG_LANE && mSmall || a.status == INCOMPLETE && op == OP_PROBE, "status");
                check(a.format == 0 && a.width == 0 && a.height == 0 && a.extra == 0 && payload == 0,
                        "failure with values");
                readEnd(a.status, deadline);
                if (a.status == INCOMPLETE) {
                    a.status = INVALID;
                    a.sourceError = 2;
                }
                return a;
            }
            if (a.colorSpace == 8) {
                check(payload >= 64 && (op == OP_PROBE ? payload == 64 : op == OP_FRAMES
                        ? payload <= MAX_FRAMES_BYTES : op == OP_JPEG_ROWS
                        || payload <= 64L + MAX_PIXELS*4L + GAIN_BLOCK_BYTES + MAX_GAIN_PIXELS*4L),
                        "colour description length");
                if (mBudget != null && !mBudget.reserve(mLane, 128)) {
                    drain(payload, deadline);
                    if (op == OP_PROBE) readEnd(OK, deadline);
                    else readPixelsEnd(deadline, partialPixels(op, a.format));
                    Answer noRoom = new Answer();
                    noRoom.status = INTERNAL;
                    noRoom.noBudget = true;
                    return noRoom;
                }
                held = mBudget != null ? 128 : 0;
                ByteBuffer encoded = readExact(64, deadline);
                float[] description = new float[16];
                for (int i=0; i<16; ++i) description[i] = encoded.getFloat();
                check(isColorDescription(description), "colour description");
                a.colorDescription = description;
                payload -= 64;
            }
            switch (op) {
                case OP_PING:
                    // extra: the CPUs the VM has online (0 when it could not count them).
                    check(a.format == 0 && a.width == 0 && a.height == 0 && a.extra >= 0 && a.extra <= MAX_VM_CPUS
                            && payload == 0, "ping");
                    break;
                case OP_PROBE:
                    checkFormat(a.format);
                    checkSize(a.width, a.height, MAX_DIMENSION, MAX_DIMENSION);
                    if (a.extra > 1) {
                        check((a.extra & ~(1 | (31 << 8) | (1 << 16) | PROBE_METADATA | PROBE_PLAIN_JPEG_HEADER
                                | PROBE_HEIF_TRANSFORM_MASK)) == 0
                                && (a.extra & PROBE_METADATA) != 0, "probe metadata flags");
                        a.bitDepth = (a.extra >>> 8) & 31;
                        check(a.bitDepth == 1 || a.bitDepth == 2 || a.bitDepth == 4 || a.bitDepth == 8
                                || a.bitDepth == 10 || a.bitDepth == 12 || a.bitDepth == 16, "source depth");
                        a.hasAlpha = (a.extra & (1 << 16)) != 0;
                        a.plainJpegHeader = (a.extra & PROBE_PLAIN_JPEG_HEADER) != 0;
                        check(!a.plainJpegHeader || (a.status == OK && a.format == FORMAT_JPEG && a.bitDepth == 8
                                && !a.hasAlpha && a.sourceError == 0), "gain metadata negative");
                        a.heifTransform = (a.extra & PROBE_HEIF_TRANSFORM_MASK) >>> PROBE_HEIF_TRANSFORM_SHIFT;
                        check(a.heifTransform == 0 || (a.format == FORMAT_HEIF && a.heifTransform <= 8),
                                "HEIF display transform");
                        a.extra &= 1;
                    }
                    // Only GIF, WebP, PNG (APNG), HEIF and AVIF can be animated.
                    check(a.extra == 0 || (a.extra == 1 && mayBeAnimated(a.format)), "animated");
                    check(payload == 0, "probe payload");
                    break;
                case OP_JPEG_ROWS:
                    // Exactly the stored size asked, never turned, plain RGBA: the caller reads the pixels next.
                    check(!mSmall && a.format == FORMAT_JPEG && a.width == arg0 && a.height == arg1 && a.extra == 0
                            && a.pixelFormat == 0 && (payload & 0xffffffffL) == 4L * arg0 * arg1, "JPEG rows");
                    a.rows = true;
                    return a;
                case OP_THUMBNAIL:
                case OP_REGION:
                case OP_GAINMAP:
                case OP_GAIN_REGION:
                case OP_HOOK:
                    if (op == OP_THUMBNAIL) {
                        a.mirrored = (a.extra & MIRRORED) != 0;
                        a.extra &= ~MIRRORED;
                    }
                    if (op == OP_GAINMAP || op == OP_GAIN_REGION) {
                        a.gainMono = (a.extra & GAIN_MONO) != 0;
                        a.extra &= ~GAIN_MONO;
                    }
                    check(a.extra == 0 || a.extra == 90 || a.extra == 180 || a.extra == 270, "rotation");
                    if (op == OP_REGION) {
                        // A region: never turned, at most the reply size its request allows, no gain map.
                        checkFormat(a.format);
                        check(a.extra == 0, "region rotation");
                        checkSize(a.width, a.height, regionOut(arg2, arg4 & 0xffff), regionOut(arg3, arg4 & 0xffff));
                        check(payload == a.width * a.height * ((a.pixelFormat & 1) != 0 ? 8 : 4), "region pixel length");
                    } else if (op == OP_GAINMAP) {
                        check(a.format == FORMAT_JPEG && a.extra == 0 && a.colorSpace == COLOR_SRGB
                                && a.pixelFormat == 0, "gain map pixels");
                        checkSize(a.width, a.height, arg0, arg1);
                    } else if (op == OP_GAIN_REGION) {
                        // A region of the gain image: a region's limits, sRGB, never turned.
                        check(a.format == FORMAT_JPEG && a.extra == 0 && a.colorSpace == COLOR_SRGB
                                && a.pixelFormat == 0, "gain region pixels");
                        checkSize(a.width, a.height, regionOut(arg2, arg4 & 0xffff), regionOut(arg3, arg4 & 0xffff));
                    } else if (op == OP_THUMBNAIL) {
                        checkFormat(a.format);
                        // The box is for the image as shown: turned by 90 or 270 degrees, the stored image fits it
                        // the other way round.
                        boolean turned = a.extra == 90 || a.extra == 270;
                        checkSize(a.width, a.height, turned ? arg1 : arg0, turned ? arg0 : arg1);
                    } else {
                        check(a.width >= 1 && a.width <= 2 && a.height == 1, "hook size");
                    }
                    check((long) a.width * a.height <= ((a.pixelFormat & 1) != 0 ? MAX_PIXELS / 2 : MAX_PIXELS), "pixels");
                    check(!mSmall || (long) a.width * a.height <= SMALL_MAX_PIXELS, "small lane pixels");
                    int baseBytes = a.width * a.height * ((a.pixelFormat & 1) != 0 ? 8 : 4);
                    // The base pixels, or (Ultra HDR, thumbnails only) the base pixels, the gain block and the gain
                    // map, whose length the block gives and is checked below. A gain map is at most the base image's
                    // size and MAX_GAIN_PIXELS.
                    long gainMax = 4L * Math.min((long) a.width * a.height, MAX_GAIN_PIXELS);
                    check(payload == baseBytes || (a.pixelFormat == 0 && op == OP_THUMBNAIL && payload > baseBytes + GAIN_BLOCK_BYTES
                            && payload <= baseBytes + GAIN_BLOCK_BYTES + gainMax), "pixel length");
                    if (mBudget != null && !mBudget.reserve(mLane, payload)) {
                        // No memory for these pixels now: read past them, keep the link, answer "try later".
                        drain(payload, deadline);
                        readPixelsEnd(deadline, partialPixels(op, a.format));
                        Answer later = new Answer();
                        later.status = INTERNAL;
                        later.noBudget = true;
                        return later;
                    }
                    // From here the reservation is given back on every way out (held), unless the answer with its
                    // pixels is handed over: then the caller gives it back when done (a.reserved).
                    held += mBudget != null ? payload : 0;
                    byte[] pixels = readExact(baseBytes, deadline).array();
                    if (payload != baseBytes) {
                        String bad = readGainBlock(a, payload - baseBytes, deadline);
                        if (bad != null) {
                            // A worker that failed before or during its gain block: the VM kept the promised length
                            // with zeros. The rest is read past unseen, and only a failure trailer may follow.
                            drain(payload - baseBytes - GAIN_BLOCK_BYTES, deadline);
                            int lateEnd = readPixelsEnd(deadline);
                            check(lateEnd != OK, bad);
                            Answer late = new Answer();
                            late.status = lateEnd;
                            return late;
                        }
                        a.gainPixels = readExact(a.gainWidth * a.gainHeight * 4, deadline).array();
                    }
                    // A worker that failed after its header: the VM kept the length with zeros and its trailer says
                    // INVALID (the file), INTERNAL (the worker died), BUSY (not the file) or, from the small lane,
                    // BIG_LANE. A clean answer, not a broken link. Never UNSUPPORTED after pixels.
                    int endStatus = readPixelsEnd(deadline, partialPixels(op, a.format));
                    if (endStatus == INCOMPLETE || endStatus == MALFORMED) {
                        check(a.format == FORMAT_JPEG || a.format == FORMAT_PNG || a.format == FORMAT_GIF
                                || a.format == FORMAT_WEBP || a.format == FORMAT_BMP || a.format == FORMAT_WBMP,
                                "partial format");
                        a.sourceError = endStatus - 5;
                        endStatus = OK;
                    }
                    if (endStatus != OK) {
                        Answer bad = new Answer();
                        bad.status = endStatus;
                        return bad;
                    }
                    if ((a.pixelFormat & 1) != 0) checkPremultipliedWide(pixels, (a.pixelFormat & 2) != 0);
                    else if ((a.pixelFormat & 2) == 0) checkPremultiplied(pixels);
                    if (op == OP_GAINMAP || op == OP_GAIN_REGION) {
                        for (int i = 3; i < pixels.length; i += 4) {
                            check(pixels[i] == (byte) 255, "gain pixels alpha");
                            check(!a.gainMono || (pixels[i - 3] == pixels[i - 2] && pixels[i - 3] == pixels[i - 1]),
                                    "grey gain pixels");
                        }
                    }
                    if (a.gainPixels != null) {
                        for (int i = 3; i < a.gainPixels.length; i += 4) {
                            check(a.gainPixels[i] == (byte) 255, "gain alpha");
                        }
                    }
                    a.pixels = pixels;
                    a.reserved = held;
                    held = 0;
                    return a;
                case OP_FRAMES: {
                    check(!mSmall, "frames from the small lane"); // the small lane sends every animation on
                    check(a.format == FORMAT_GIF || a.format == FORMAT_WEBP || a.format == FORMAT_AVIF
                            || a.format == FORMAT_HEIF, "frames format");
                    checkSize(a.width, a.height, arg0, arg1);
                    int count = a.extra;
                    long frame = (long) a.width * a.height * 4;
                    final boolean windowed = arg3 != 0;
                    final boolean band = arg4 != 0;
                    long total = (band ? FRAMES_BAND_HEADER : windowed ? FRAMES_WINDOW_HEADER : 4)
                            + count * (4 + frame);
                    check(count >= 1 && count <= MAX_FRAMES && total + (a.colorDescription != null ? 64 : 0) <= MAX_FRAMES_BYTES && payload == total,
                            "frames length");
                    if (mBudget != null && !mBudget.reserve(mLane, payload)) {
                        drain(payload, deadline);
                        readPixelsEnd(deadline);
                        Answer noRoom = new Answer();
                        noRoom.status = INTERNAL;
                        noRoom.noBudget = true;
                        return noRoom;
                    }
                    held += mBudget != null ? payload : 0;
                    // Straight into the frames: the pixels are held once, never twice.
                    int loops = readExact(4, deadline).getInt();
                    if (windowed) {
                        // The window asked for, of an animation whose frame count fits, holding the frames the
                        // count rule gives.
                        a.firstFrame = readExact(4, deadline).getInt();
                        a.totalFrames = readExact(4, deadline).getInt();
                        check(a.firstFrame == arg2 && a.totalFrames >= 1 && a.totalFrames <= MAX_TIMELINE_FRAMES
                                && (band ? count == 1 && arg2 < a.totalFrames
                                        : count == framesWindowCount(arg2, arg3, a.totalFrames, frame,
                                                a.colorDescription != null ? 64 : 0)), "frame window");
                        if (band) {
                            // The frame's height, and exactly the rows from the asked top.
                            a.frameHeight = readExact(4, deadline).getInt();
                            int top = arg4 - 1;
                            check(a.frameHeight >= 1 && a.frameHeight <= arg1 && top < a.frameHeight
                                    && a.height == Math.min(framesBandRows(a.width), a.frameHeight - top),
                                    "frame band");
                        }
                    }
                    int[] durations = new int[count];
                    byte[] framePixels = new byte[(int) (count * frame)];
                    for (int i = 0; i < count; i++) {
                        durations[i] = readExact(4, deadline).getInt();
                        readInto(framePixels, (int) (i * frame), (int) frame, deadline);
                    }
                    int frameEnd = readPixelsEnd(deadline);
                    if (frameEnd != OK) {
                        Answer failed = new Answer();
                        failed.status = frameEnd;
                        return failed;
                    }
                    check(loops >= 0 && loops <= 65535, "loops");
                    for (int d : durations) check(d >= 0 && d <= MAX_FRAME_MILLIS, "frame duration");
                    checkPremultiplied(framePixels);
                    a.loops = loops;
                    a.durations = durations;
                    a.pixels = framePixels;
                    a.reserved = held;
                    held = 0;
                    return a;
                }
                default:
                    throw new IllegalArgumentException("op");
            }
            readEnd(OK, deadline);
            a.reserved = held;
            held = 0;
            return a;
        } catch (IOException | RuntimeException | Error e) {
            // Anything at all, out of memory included, leaves the link in an unknown state: it is not used again.
            close();
            if (e instanceof SourceFailedException) throw (SourceFailedException) e;
            if (e instanceof Error) throw new HostFailureException(e.getClass().getSimpleName() + ": " + e.getMessage());
            mTimedOut = e instanceof java.io.InterruptedIOException;
            if (e instanceof ProtocolException) throw (ProtocolException) e;
            if (e instanceof IllegalArgumentException) throw (IllegalArgumentException) e;
            throw new ProtocolException(e.getClass().getSimpleName() + ": " + e.getMessage());
        } finally {
            // A link that failed between the pixels and the trailer, a late failure, bad pixels: the reservation goes
            // back here, so it can never leak.
            if (held > 0) mBudget.release(mLane, held);
        }
    }

    /**
     * After an OP_JPEG_ROWS header: the next n pixel bytes into b, every alpha 255, OK. With n 0 the trailer: OK, a cut
     * or malformed source's INCOMPLETE or MALFORMED, else the worker's verdict. A stripe that is not opaque is a worker
     * that ended after the header, its length kept with zeros: the rest (after bytes) is read past and its trailer's
     * verdict (INVALID, INTERNAL, BUSY) returned, the link in step. Any other failure ends the link, as call does.
     */
    int rows(byte[] b, int n, long after, long deadline) throws IOException {
        try {
            if (n == 0) return readPixelsEnd(deadline, true);
            readInto(b, 0, n, deadline);
            for (int i = 3; i < n; i += 4) {
                if (b[i] == (byte) 255) continue;
                check(after >= 0 && after <= Integer.MAX_VALUE, "rows length");
                drain((int) after, deadline);
                int end = readPixelsEnd(deadline, true);
                check(end != OK && end != INCOMPLETE && end != MALFORMED, "row alpha");
                return end;
            }
            return OK;
        } catch (IOException | RuntimeException e) {
            close();
            mTimedOut = e instanceof java.io.InterruptedIOException;
            throw e instanceof IOException ? (IOException) e : new ProtocolException(e.toString());
        }
    }

    /**
     * The gain block into a, checked against the base and the gain part's length (block and map). Null when it holds,
     * else what it broke.
     */
    private static boolean isColorDescription(float[] p) {
        if (p == null || p.length != 16) return false;
        for (float value : p) if (!Float.isFinite(value) || Math.abs(value) > 65536.0f) return false;
        final double det = (double)p[0] * ((double)p[4]*p[8] - (double)p[7]*p[5])
                - (double)p[3] * ((double)p[1]*p[8] - (double)p[7]*p[2])
                + (double)p[6] * ((double)p[1]*p[5] - (double)p[4]*p[2]);
        if (!Double.isFinite(det) || Math.abs(det) < 1e-12) return false;
        for (int i=0; i<9; i+=3) if (Math.abs((double)p[i]+p[i+1]+p[i+2]) < 1e-12) return false;
        final double a=p[9], c=p[11], d=p[12], g=p[15];
        return d >= 0 && d <= 1.00000011920928955078125 && a >= 0 && c >= 0 && g >= 0
                && !(d == 0 && (a == 0 || g == 0)) && !(d >= 1 && c == 0)
                && !((a == 0 || g == 0) && c == 0) && p[9]*p[12]+p[10] >= 0;
    }

    private static int halfWord(byte[] pixels, int at) {
        return (pixels[at] & 255) | ((pixels[at + 1] & 255) << 8);
    }

    private static void checkPremultipliedWide(byte[] pixels) throws ProtocolException {
        checkPremultipliedWide(pixels, false);
    }

    private static void checkPremultipliedWide(byte[] pixels, boolean straight) throws ProtocolException {
        check(pixels.length % 8 == 0, "wide pixel length");
        for (int at = 0; at < pixels.length; at += 8) {
            final int alpha = halfWord(pixels, at + 6);
            check(alpha <= 0x3c00, "wide alpha");
            for (int channel = 0; channel < 3; channel++) {
                check(halfWord(pixels, at + channel * 2) <= (straight ? 0x3c00 : alpha), "wide premultiplied colour");
            }
        }
    }

    private String readGainBlock(Answer a, int gainPart, long deadline) throws IOException {
        ByteBuffer g = readExact(GAIN_BLOCK_BYTES, deadline);
        if (g.getInt() != GAIN_MAGIC) return "gain block";
        int w = g.getInt(), h = g.getInt();
        if (w < 1 || h < 1 || w > a.width || h > a.height || (long) w * h > MAX_GAIN_PIXELS) return "gain map size";
        if (gainPart != GAIN_BLOCK_BYTES + w * h * 4) return "gain map length";
        float[] params = new float[GAIN_PARAMS];
        for (int i = 0; i < GAIN_PARAMS; i++) params[i] = g.getFloat();
        if (!gainParamsOk(params)) return "gain map parameters";
        a.gainWidth = w;
        a.gainHeight = h;
        a.gainParams = params;
        return null;
    }

    private void drain(int n, long deadline) throws IOException {
        byte[] b = new byte[(int) Math.min(n, 64 * 1024)];
        while (n > 0) {
            int k = mChannel.read(b, 0, Math.min(n, b.length), deadline);
            if (k <= 0) throw new ProtocolException("stream ended in skipped pixels");
            n -= k;
        }
    }

    /**
     * The trailer after pixels, read or skipped: OK, or the verdict of a worker that failed after its header (INVALID,
     * INTERNAL, BUSY, BIG_LANE from the small lane). Anything else breaks the link, also when the pixels were skipped.
     */
    private static boolean partialPixels(int operation, int format) {
        return (operation == OP_THUMBNAIL || operation == OP_REGION)
                && (format == FORMAT_JPEG || format == FORMAT_PNG || format == FORMAT_GIF
                || format == FORMAT_WEBP || format == FORMAT_BMP || format == FORMAT_WBMP);
    }

    private int readPixelsEnd(long deadline) throws IOException {
        return readPixelsEnd(deadline, false);
    }

    private int readPixelsEnd(long deadline, boolean allowPartial) throws IOException {
        ByteBuffer e = readExact(END_BYTES, deadline);
        check(e.getInt() == END_MAGIC, "end");
        int status = e.getInt();
        check(status == OK || status == INVALID || status == INTERNAL || status == BUSY || status == BIG_LANE && mSmall
                || allowPartial && (status == INCOMPLETE || status == MALFORMED), "end status " + status);
        return status;
    }

    private void readEnd(int status, long deadline) throws IOException {
        ByteBuffer e = readExact(END_BYTES, deadline);
        int magic = e.getInt();
        int endStatus = e.getInt();
        check(magic == END_MAGIC, "end");
        check(endStatus == status, "end status " + endStatus);
    }

    private void readInto(byte[] b, int off, int n, long deadline) throws IOException {
        int got = 0;
        while (got < n) {
            int k = mChannel.read(b, off + got, n - got, deadline);
            if (k <= 0) throw new ProtocolException("stream ended after " + got + " of " + n);
            got += k;
            mReplied = true;
        }
    }

    private ByteBuffer readExact(int n, long deadline) throws IOException {
        byte[] b = new byte[n];
        int got = 0;
        while (got < n) {
            int k = mChannel.read(b, got, n - got, deadline);
            if (k <= 0) throw new ProtocolException("stream ended after " + got + " of " + n);
            got += k;
            mReplied = true;
        }
        return ByteBuffer.wrap(b).order(ByteOrder.LITTLE_ENDIAN);
    }

    /** As the VM's gainmap_params_ok: finite, ratios within 2^-16 to 2^16, gamma above 0 up to 16, epsilons 0 to 1. */
    static boolean gainParamsOk(float[] p) {
        if (p == null || p.length != GAIN_PARAMS) return false;
        for (float v : p) if (!Float.isFinite(v)) return false;
        for (int c = 0; c < 3; c++) {
            float lo = p[c], hi = p[3 + c], gamma = p[6 + c], es = p[9 + c], eh = p[12 + c];
            if (!(lo >= 1f / 65536 && lo <= hi && hi <= 65536)) return false;
            if (!(gamma > 0 && gamma <= 16)) return false;
            if (!(es >= 0 && es <= 1 && eh >= 0 && eh <= 1)) return false;
        }
        return p[15] >= 1 && p[15] <= p[16] && p[16] <= 65536;
    }

    private static void check(boolean ok, String what) throws ProtocolException {
        if (!ok) throw new ProtocolException("bad " + what);
    }

    /** The contract's rule, as DecodeChecks.mayBeAnimated: only GIF, WebP, PNG (APNG), HEIF and AVIF. */
    static boolean mayBeAnimated(int format) {
        return format == FORMAT_GIF || format == FORMAT_WEBP || format == FORMAT_PNG || format == FORMAT_HEIF
                || format == FORMAT_AVIF;
    }

    private static void checkFormat(int format) throws ProtocolException {
        check(format >= FORMAT_JPEG && format <= FORMAT_WBMP, "format");
    }

    private static void checkSize(int w, int h, int maxW, int maxH) throws ProtocolException {
        check(w >= 1 && h >= 1 && w <= maxW && h <= maxH && w <= MAX_DIMENSION && h <= MAX_DIMENSION, "size");
    }

    private static void checkPremultiplied(byte[] p) throws ProtocolException {
        for (int i = 0; i < p.length; i += 4) {
            int a = p[i + 3] & 0xff;
            if ((p[i] & 0xff) > a || (p[i + 1] & 0xff) > a || (p[i + 2] & 0xff) > a) {
                throw new ProtocolException("colour above alpha at pixel " + i / 4);
            }
        }
    }
}
