/* Copyright (C) 2026 DiamaneOS */
package de.diamaneos.sanitizer;

import java.io.IOException;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/** Windows of frames: the first frame echoed, the total within MAX_FRAMES and exactly the frames the rule gives. */
public final class FrameWindowChecks {
    private static int passed, failed;

    private static final class Wire implements GuestLink.Channel {
        final byte[] reply;
        int at;
        Wire(byte[] reply) { this.reply = reply; }
        @Override public int read(byte[] bytes, int offset, int length, long deadline) {
            int count = Math.min(length, reply.length - at);
            if (count <= 0) return 0;
            System.arraycopy(reply, at, bytes, offset, count);
            at += count;
            return count;
        }
        @Override public void write(byte[] bytes, int offset, int length, long deadline) { }
        @Override public void close() { }
    }

    private static final class Budget implements GuestLink.Budget {
        long held;
        @Override public boolean reserve(String lane, long bytes) { held += bytes; return true; }
        @Override public void release(String lane, long bytes) { held -= bytes; }
    }

    private static void check(boolean value, String name) {
        if (value) passed++;
        else { failed++; System.out.println("FAIL " + name); }
    }

    // A frames reply of n frames of w x h, the window header (loops, first, total) when windowed.
    private static byte[] reply(int w, int h, int n, boolean windowed, int first, int total) {
        int frame = w * h * 4;
        int payload = (windowed ? 12 : 4) + n * (4 + frame);
        ByteBuffer b = ByteBuffer.allocate(32 + payload + 8).order(ByteOrder.LITTLE_ENDIAN);
        b.putInt(GuestLink.REPLY_MAGIC).putInt(0).putInt(3).putInt(w).putInt(h).putInt(n).putInt(payload).putInt(0);
        b.putInt(0);
        if (windowed) b.putInt(first).putInt(total);
        for (int i = 0; i < n; i++) {
            b.putInt(40);
            for (int p = 0; p < w * h; p++) b.put((byte) (first + i)).put((byte) 0).put((byte) 0).put((byte) 255);
        }
        b.putInt(GuestLink.END_MAGIC).putInt(0);
        return b.array();
    }

    // A band reply: one frame's rows, the header with the whole frame's height.
    private static byte[] band(int w, int rows, int n, int first, int total, int frameHeight) {
        int payload = 16 + n * (4 + w * rows * 4);
        ByteBuffer b = ByteBuffer.allocate(32 + payload + 8).order(ByteOrder.LITTLE_ENDIAN);
        b.putInt(GuestLink.REPLY_MAGIC).putInt(0).putInt(3).putInt(w).putInt(rows).putInt(n).putInt(payload).putInt(0);
        b.putInt(0).putInt(first).putInt(total).putInt(frameHeight);
        for (int i = 0; i < n; i++) {
            b.putInt(40);
            for (int p = 0; p < w * rows; p++) b.put((byte) (first + i)).put((byte) 0).put((byte) 0).put((byte) 255);
        }
        b.putInt(GuestLink.END_MAGIC).putInt(0);
        return b.array();
    }

    private static GuestLink.Answer call(byte[] bytes, Budget budget, int box, int first, int window)
            throws Exception {
        return call(bytes, budget, box, box, first, window, 0);
    }

    private static GuestLink.Answer call(byte[] bytes, Budget budget, int boxW, int boxH, int first, int window,
            int band) throws Exception {
        GuestLink link = new GuestLink(new Wire(bytes), false);
        link.setBudget(budget, "frames-test");
        Method method = GuestLink.class.getDeclaredMethod("call", int.class, int.class, int.class,
                int.class, int.class, int.class, GuestLink.Source.class, long.class);
        method.setAccessible(true);
        try {
            return (GuestLink.Answer) method.invoke(link, GuestLink.OP_FRAMES, boxW, boxH, first, window, band,
                    GuestLink.source(new byte[0], 0), Long.MAX_VALUE);
        } catch (InvocationTargetException error) {
            Throwable cause = error.getCause();
            if (cause instanceof Exception) throw (Exception) cause;
            throw error;
        } finally { link.close(); }
    }

    private static void accepts(String name, byte[] bytes, int box, int first, int window, int n, int total) {
        Budget budget = new Budget();
        try {
            GuestLink.Answer a = call(bytes, budget, box, first, window);
            check(a.status == 0 && a.extra == n && a.durations.length == n && a.firstFrame == (window == 0 ? 0 : first)
                    && a.totalFrames == (window == 0 ? 0 : total) && (n == 0 || a.pixels[0] == (byte) first), name);
            budget.release("frames-test", a.reserved);
        } catch (Exception error) {
            check(false, name + " " + error);
        }
        check(budget.held == 0, name + " charge");
    }

    private static void refuses(String name, byte[] bytes, int box, int first, int window) {
        Budget budget = new Budget();
        try {
            GuestLink.Answer a = call(bytes, budget, box, first, window);
            budget.release("frames-test", a.reserved);
            check(false, name);
        } catch (IOException expected) {
            check(true, name);
        } catch (Exception error) {
            check(false, name + " wrong failure " + error);
        }
        check(budget.held == 0, name + " charge rollback");
    }

    static void run() throws Exception {
        accepts("every frame as before", reply(2, 2, 3, false, 0, 3), 4, 0, 0, 3, 3);
        accepts("a window in the middle", reply(2, 2, 4, true, 5, 10), 4, 5, 4, 4, 10);
        accepts("the last window ends with the animation", reply(2, 2, 2, true, 8, 10), 4, 8, 4, 2, 10);
        refuses("another first frame than asked", reply(2, 2, 4, true, 4, 10), 4, 5, 4);
        refuses("fewer frames than the window holds", reply(2, 2, 3, true, 5, 10), 4, 5, 4);
        refuses("more frames than asked", reply(2, 2, 5, true, 5, 10), 4, 5, 4);
        refuses("a window past the end", reply(2, 2, 1, true, 10, 10), 4, 10, 4);
        accepts("a window's total above the every-frame limit", reply(2, 2, 4, true, 5, GuestLink.MAX_FRAMES + 1), 4,
                5, 4, 4, GuestLink.MAX_FRAMES + 1);
        refuses("a window without its header", reply(2, 2, 4, false, 5, 10), 4, 5, 4);
        refuses("every frame with a window header", reply(2, 2, 3, true, 0, 3), 4, 0, 0);
        // Large frames: the window holds only what fits one reply.
        int side = 1600; // 1600 x 1600 x 4 bytes, three fit 32 MiB with their headers
        int fit = GuestLink.framesWindowCount(0, 100, 500, (long) side * side * 4, 0);
        check(fit == 3, "large frames: three per window, got " + fit);
        accepts("large frames: the window that fits", reply(side, side, fit, true, 0, 500), side, 0, 100, fit, 500);
        refuses("large frames: one more than fits", reply(side, side, fit + 1, true, 0, 500), side, 0, 100);
        check(GuestLink.framesWindowCount(0, 1, 1, 32L << 20, 0) == 0, "a frame of the whole reply limit is no window");
        timelineAndBands();
        System.out.println("FRAME-WINDOW pass=" + passed + " fail=" + failed);
        if (failed != 0) throw new AssertionError("frame window checks failed");
    }

    private static void bandCase(String name, boolean good, byte[] bytes, int boxW, int boxH, int first, int band) {
        Budget budget = new Budget();
        try {
            GuestLink.Answer a = call(bytes, budget, boxW, boxH, first, 1, band);
            check(good && a.status == 0 && a.extra == 1 && a.firstFrame == first, name + " " + a.frameHeight);
            budget.release("frames-test", a.reserved);
        } catch (IOException e) {
            check(!good, name + " " + e.getMessage());
        } catch (Exception e) {
            check(false, name + " " + e);
        }
        check(budget.held == 0, name + " charge");
    }

    // Animations above MAX_FRAMES in windows, up to MAX_TIMELINE_FRAMES, and bands of frames above 8 MiPix.
    private static void timelineAndBands() {
        accepts("a window of a 9000-frame animation", reply(2, 2, 4, true, 8990, 9000), 4, 8990, 4, 4, 9000);
        refuses("a total above the timeline ceiling",
                reply(2, 2, 4, true, 5, GuestLink.MAX_TIMELINE_FRAMES + 1), 4, 5, 4);
        int w = 4096, rows = GuestLink.framesBandRows(w), height = rows + 900;
        check(rows == 2047, "a band of a 4096-pixel frame holds 2047 rows, got " + rows);
        bandCase("the last band of a frame", true, band(w, 900, 1, 7, 50, height), w, height, 7, rows + 1);
        bandCase("a band one row short", false, band(w, 899, 1, 7, 50, height), w, height, 7, rows + 1);
        bandCase("a band with another frame height", false, band(w, 900, 1, 7, 50, height + 1), w, height, 7,
                rows + 1);
        bandCase("a frame taller than the box", false, band(w, 900, 1, 7, 50, height), w, height - 1, 7, rows + 1);
        bandCase("a band past the frame", false, band(w, 1, 1, 7, 50, rows), w, height, 7, rows + 1);
        bandCase("a band of two frames", false, band(w, 450, 2, 7, 50, height), w, height, 7, rows + 1);
        bandCase("a band of a frame past the end", false, band(w, 900, 1, 50, 50, height), w, height, 50, rows + 1);
        bandCase("a band without its frame height", false, reply(w, 900, 1, true, 7, 50), w, height, 7, rows + 1);
    }

    public static void main(String[] arguments) throws Exception { run(); }
}
