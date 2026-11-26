/* Copyright (C) 2026 DiamaneOS */
package de.diamaneos.sanitizer;

import java.io.IOException;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;

/** Explicit straight storage keeps every traditional reply strict. */
public final class StraightReplyChecks {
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
        long held, requested;
        boolean refuse;
        @Override public boolean reserve(String lane, long bytes) {
            requested = bytes;
            if (refuse) return false;
            held += bytes;
            return true;
        }
        @Override public void release(String lane, long bytes) { held -= bytes; }
    }

    private static byte[] half(int red, int green, int blue, int alpha) {
        return ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN)
                .putShort((short) red).putShort((short) green).putShort((short) blue).putShort((short) alpha).array();
    }

    private static byte[] reply(int word, byte[] pixels, int end) {
        return ByteBuffer.allocate(40 + pixels.length).order(ByteOrder.LITTLE_ENDIAN)
                .putInt(GuestLink.REPLY_MAGIC).putInt(0).putInt(2).putInt(1).putInt(1)
                .putInt(0).putInt(pixels.length).putInt(word).put(pixels)
                .putInt(GuestLink.END_MAGIC).putInt(end).array();
    }

    private static GuestLink.Answer call(int operation, int requested, byte[] bytes, Budget budget) throws Exception {
        GuestLink link = new GuestLink(new Wire(bytes), false);
        link.setBudget(budget, "straight-test");
        Method method = GuestLink.class.getDeclaredMethod("call", int.class, int.class, int.class,
                int.class, int.class, int.class, GuestLink.Source.class, long.class);
        method.setAccessible(true);
        try {
            return (GuestLink.Answer) method.invoke(link, operation, operation == 7 ? 0 : 1,
                    operation == 7 ? 0 : 1, operation == 7 ? 1 : requested,
                    operation == 7 ? 1 : 0, operation == 7 ? 1 | requested << 16 : 0,
                    GuestLink.source(new byte[0], 0), Long.MAX_VALUE);
        } catch (InvocationTargetException error) {
            Throwable cause = error.getCause();
            if (cause instanceof Exception) throw (Exception) cause;
            throw error;
        } finally {
            link.close();
        }
    }

    private static void check(boolean condition, String name) {
        if (condition) passed++;
        else { failed++; System.out.println("FAIL " + name); }
    }

    private static void accepts(String name, int format, byte[] pixels) {
        Budget budget = new Budget();
        try {
            GuestLink.Answer answer = call(7, format, reply(format << 8, pixels, 0), budget);
            check(answer.status == 0 && answer.pixelFormat == format && Arrays.equals(answer.pixels, pixels)
                    && answer.reserved == pixels.length && budget.held == pixels.length
                    && budget.requested == pixels.length, name);
            budget.release("straight-test", answer.reserved);
        } catch (Exception error) {
            check(false, name + " " + error);
        }
        check(budget.held == 0, name + " charge cleanup");
    }

    private static void refuses(String name, int operation, int requested, int word, byte[] pixels) {
        Budget budget = new Budget();
        try {
            GuestLink.Answer answer = call(operation, requested, reply(word, pixels, 0), budget);
            budget.release("straight-test", answer.reserved);
            check(false, name);
        } catch (GuestLink.ProtocolException expected) {
            check(true, name);
        } catch (Exception error) {
            check(false, name + " wrong exception " + error);
        }
        check(budget.held == 0, name + " rollback");
    }

    static void run() throws Exception {
        byte[] rgba = {(byte) 255, 0, (byte) 128, 0};
        accepts("transparent RGB survives", 2, rgba);
        accepts("straight F16 survives", 3, half(0x3c00, 0x3800, 1, 0));
        accepts("straight F16 above alpha survives", 3, half(0x3c00, 0x3800, 1, 0x3400));
        refuses("ordinary bytes still premultiplied", 7, 0, 0, rgba);
        refuses("ordinary F16 still premultiplied", 7, 1, 0x100, half(0x3c00, 0, 0, 0));
        refuses("unsolicited straight bytes", 7, 0, 0x200, rgba);
        refuses("unsolicited straight F16", 7, 1, 0x300, half(0, 0, 0, 0));
        refuses("silently premultiplied bytes", 7, 2, 0, new byte[4]);
        refuses("silently premultiplied F16", 7, 3, 0x100, half(0, 0, 0, 0));
        refuses("straight thumbnail is not admitted", 3, 2, 0x200, rgba);
        refuses("unknown storage bit", 7, 2, 0x600, rgba);
        refuses("short straight bytes", 7, 2, 0x200, new byte[3]);
        refuses("long straight bytes", 7, 2, 0x200, new byte[5]);
        refuses("short straight F16", 7, 3, 0x300, new byte[7]);
        refuses("long straight F16", 7, 3, 0x300, new byte[9]);
        for (int value : new int[] {0x7e00, 0x7c00, 0x8000, 0x8001, 0x3c01}) {
            refuses("invalid straight component " + value, 7, 3, 0x300, half(value, 0, 0, 0));
            refuses("invalid straight alpha " + value, 7, 3, 0x300, half(0, 0, 0, value));
        }
        Budget webpBudget = new Budget();
        byte[] webp = reply(0x200, rgba, 0);
        ByteBuffer.wrap(webp).order(ByteOrder.LITTLE_ENDIAN).putInt(8, GuestLink.FORMAT_WEBP);
        GuestLink.Answer resized = call(3, 2, webp, webpBudget);
        check(resized.pixelFormat == 2 && Arrays.equals(rgba, resized.pixels)
                && webpBudget.held == 4, "explicit native straight WebP thumbnail");
        webpBudget.release("straight-test", resized.reserved);
        check(webpBudget.held == 0, "straight WebP charge transfer");
        refuses("wide straight thumbnail is not admitted", 3, 3, 0x300, half(0, 0, 0, 0));
        Budget noRoom = new Budget();
        noRoom.refuse = true;
        GuestLink.Answer later = call(7, 3, reply(0x300, half(0x3c00, 0, 0, 0), 0), noRoom);
        check(later.noBudget && later.pixels == null && noRoom.held == 0 && noRoom.requested == 8,
                "straight no-room drains exact checked length");
        Budget late = new Budget();
        GuestLink.Answer invalid = call(7, 3, reply(0x300, half(0x3c00, 0, 0, 0), 3), late);
        check(invalid.status == 3 && invalid.pixels == null && late.held == 0, "late failure rolls back storage");
        byte[] complete = reply(0x300, half(0x3c00, 0, 0, 0), 0);
        for (int length = 0; length < complete.length; length++) {
            Budget budget = new Budget();
            try {
                GuestLink.Answer answer = call(7, 3, Arrays.copyOf(complete, length), budget);
                budget.release("straight-test", answer.reserved);
                check(false, "truncated straight reply " + length);
            } catch (IOException expected) {
                check(true, "truncated straight reply " + length);
            }
            check(budget.held == 0, "truncated reply charge rollback " + length);
        }
        System.out.println("STRAIGHT-REPLY pass=" + passed + " fail=" + failed);
        if (failed != 0) throw new AssertionError("straight reply checks failed");
    }

    public static void main(String[] arguments) throws Exception { run(); }
}
