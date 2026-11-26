/* Copyright (C) 2026 DiamaneOS */
package de.diamaneos.sanitizer;

import java.io.IOException;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;

/** Gain pixels use the ordinary bounded raw reply without unsolicited image metadata. */
public final class GainReplyChecks {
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
        boolean refuse;
        @Override public boolean reserve(String lane, long bytes) {
            if (refuse) return false;
            held += bytes;
            return true;
        }
        @Override public void release(String lane, long bytes) { held -= bytes; }
    }

    private static void check(boolean value, String name) {
        if (value) passed++;
        else { failed++; System.out.println("FAIL " + name); }
    }

    private static byte[] reply(int format, int extra, int color, byte[] pixels, int end) {
        return ByteBuffer.allocate(40 + pixels.length).order(ByteOrder.LITTLE_ENDIAN)
                .putInt(GuestLink.REPLY_MAGIC).putInt(0).putInt(format).putInt(1).putInt(1)
                .putInt(extra).putInt(pixels.length).putInt(color).put(pixels)
                .putInt(GuestLink.END_MAGIC).putInt(end).array();
    }

    private static GuestLink.Answer call(byte[] bytes, Budget budget) throws Exception {
        return call(bytes, budget, 8, 1, 1, 0, 0, 0);
    }

    private static GuestLink.Answer call(byte[] bytes, Budget budget, int op, int arg0, int arg1, int arg2,
            int arg3, int arg4) throws Exception {
        GuestLink link = new GuestLink(new Wire(bytes), false);
        link.setBudget(budget, "gain-test");
        Method method = GuestLink.class.getDeclaredMethod("call", int.class, int.class, int.class,
                int.class, int.class, int.class, GuestLink.Source.class, long.class);
        method.setAccessible(true);
        try {
            return (GuestLink.Answer) method.invoke(link, op, arg0, arg1, arg2, arg3, arg4,
                    GuestLink.source(new byte[0], 0), Long.MAX_VALUE);
        } catch (InvocationTargetException error) {
            Throwable cause = error.getCause();
            if (cause instanceof Exception) throw (Exception) cause;
            throw error;
        } finally { link.close(); }
    }

    private static void refuses(String name, byte[] bytes) {
        refuses(name, bytes, 8, 1, 1, 0, 0, 0);
    }

    private static void refuses(String name, byte[] bytes, int op, int arg0, int arg1, int arg2, int arg3,
            int arg4) {
        Budget budget = new Budget();
        try {
            GuestLink.Answer answer = call(bytes, budget, op, arg0, arg1, arg2, arg3, arg4);
            budget.release("gain-test", answer.reserved);
            check(false, name);
        } catch (IOException expected) {
            check(true, name);
        } catch (Exception error) {
            check(false, name + " wrong failure " + error);
        }
        check(budget.held == 0, name + " charge rollback");
    }

    static void run() throws Exception {
        byte[] pixels = {(byte) 128, (byte) 128, (byte) 128, (byte) 255};
        byte[] valid = reply(1, 0, 0, pixels, 0);
        Budget good = new Budget();
        try {
            GuestLink.Answer answer = call(valid, good);
            check(answer.status == 0 && answer.width == 1 && answer.height == 1
                    && answer.gainWidth == 0 && answer.gainHeight == 0
                    && Arrays.equals(answer.pixels, pixels) && good.held == 4,
                    "valid independent raw gain pixels");
            good.release("gain-test", answer.reserved);
        } catch (Exception error) { check(false, "valid gain reply " + error); }
        check(good.held == 0, "successful gain charge transfer");
        for (int format : new int[] {0, 2, 3, 4, 6, 7}) {
            refuses("wrong gain format " + format, reply(format, 0, 0, pixels, 0));
        }
        for (int extra : new int[] {1, 90, 180, 270, 1 << 16}) {
            refuses("unsolicited gain orientation " + extra, reply(1, extra, 0, pixels, 0));
        }
        for (int color : new int[] {1, 7, 8, 0x100, 0x200, 0x300}) {
            refuses("unsolicited gain colour or storage " + color, reply(1, 0, color, pixels, 0));
        }
        refuses("short gain pixel", reply(1, 0, 0, new byte[3], 0));
        refuses("long gain pixel", reply(1, 0, 0, new byte[5], 0));
        refuses("nested gain payload", reply(1, 0, 0, new byte[92], 0));
        byte[] over = valid.clone();
        ByteBuffer.wrap(over).order(ByteOrder.LITTLE_ENDIAN).putInt(12, 2);
        refuses("outside requested base geometry", over);
        refuses("nonpremultiplied gain pixel", reply(1, 0, 0, new byte[] {(byte)255, 0, 0, 0}, 0));
        refuses("transparent zero gain pixel", reply(1, 0, 0, new byte[4], 0));
        refuses("translucent premultiplied gain pixel", reply(1, 0, 0,
                new byte[] {(byte) 128, (byte) 128, (byte) 128, (byte) 128}, 0));
        for (int length = 0; length < valid.length; length++) {
            refuses("truncated gain reply " + length, Arrays.copyOf(valid, length));
        }
        Budget noRoom = new Budget();
        noRoom.refuse = true;
        try {
            GuestLink.Answer answer = call(valid, noRoom);
            check(answer.noBudget && answer.pixels == null && noRoom.held == 0,
                    "gain no-room drains checked pixels");
        } catch (Exception error) { check(false, "gain no-room " + error); }
        Budget late = new Budget();
        try {
            GuestLink.Answer answer = call(reply(1, 0, 0, pixels, 3), late);
            check(answer.status == 3 && answer.pixels == null && late.held == 0,
                    "late gain failure returns storage");
        } catch (Exception error) { check(false, "late gain failure " + error); }
        greyAndRegionReplies(pixels);
        System.out.println("GAIN-REPLY pass=" + passed + " fail=" + failed);
        if (failed != 0) throw new AssertionError("gain reply checks failed");
    }

    private static byte[] wide(int format, int extra, int width, byte[] pixels) {
        byte[] bytes = reply(format, extra, 0, pixels, 0);
        ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).putInt(12, width);
        return bytes;
    }

    // Grey gain images (GAIN_MONO) and regions of the gain image (OP_GAIN_REGION, clipped to it).
    private static void greyAndRegionReplies(byte[] grey) throws Exception {
        final int mono = GuestLink.GAIN_MONO;
        Budget budget = new Budget();
        GuestLink.Answer answer = call(reply(1, mono, 0, grey, 0), budget);
        check(answer.status == 0 && answer.gainMono && answer.extra == 0, "grey gain pixels carry the grey mark");
        budget.release("gain-test", answer.reserved);
        refuses("grey mark over coloured gain pixels",
                reply(1, mono, 0, new byte[] {(byte) 128, (byte) 127, (byte) 128, (byte) 255}, 0));
        refuses("grey mark on a thumbnail", reply(1, mono, 0, grey, 0), 3, 1, 1, 0, 0, 0);
        refuses("grey mark on a base region", reply(1, mono, 0, grey, 0), 7, 0, 0, 1, 1, 1);
        budget = new Budget();
        answer = call(reply(1, 0, 0, grey, 0), budget, 9, 0, 0, 1, 1, 1);
        check(answer.status == 0 && !answer.gainMono && answer.width == 1 && Arrays.equals(answer.pixels, grey),
                "gain region pixels");
        budget.release("gain-test", answer.reserved);
        budget = new Budget();
        byte[] two = {9, 9, 9, (byte) 255, 7, 7, 7, (byte) 255};
        answer = call(wide(1, mono, 2, two), budget, 9, 0, 0, 4, 1, 2);
        check(answer.status == 0 && answer.gainMono && answer.width == 2, "grey gain region within its sample");
        budget.release("gain-test", answer.reserved);
        check(budget.held == 0, "gain region charge transfer");
        refuses("gain region wider than its sample allows", wide(1, 0, 2, two), 9, 0, 0, 2, 1, 2);
        refuses("gain region of a PNG", reply(2, 0, 0, grey, 0), 9, 0, 0, 1, 1, 1);
        refuses("turned gain region", reply(1, 90, 0, grey, 0), 9, 0, 0, 1, 1, 1);
        refuses("gain region in Display P3", reply(1, 0, 1, grey, 0), 9, 0, 0, 1, 1, 1);
        refuses("translucent gain region", reply(1, 0, 0, new byte[] {9, 9, 9, (byte) 254}, 0), 9, 0, 0, 1, 1, 1);
        refuses("grey gain region over coloured pixels",
                reply(1, mono, 0, new byte[] {9, 8, 9, (byte) 255}, 0), 9, 0, 0, 1, 1, 1);
        refuses("gain region with a gain block", reply(1, 0, 0, new byte[92], 0), 9, 0, 0, 1, 1, 1);
        refuses("an incomplete gain region is no partial success", reply(1, 0, 0, grey, 7), 9, 0, 0, 1, 1, 1);
    }

    public static void main(String[] arguments) throws Exception { run(); }
}
