/* Copyright (C) 2026 DiamaneOS */
package de.diamaneos.sanitizer;

import java.io.IOException;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;

/** Actual wire parsing, exact wide storage charges and hostile half values. */
public final class WideReplyChecks {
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

    private static byte[] reply(int operation, int word, int extra, int width, int height, byte[] pixels, int end) {
        return ByteBuffer.allocate(40 + pixels.length).order(ByteOrder.LITTLE_ENDIAN)
                .putInt(GuestLink.REPLY_MAGIC).putInt(0).putInt(operation == 1 ? 0 : 2)
                .putInt(width).putInt(height).putInt(extra).putInt(pixels.length).putInt(word)
                .put(pixels).putInt(GuestLink.END_MAGIC).putInt(end).array();
    }

    private static GuestLink.Answer call(int operation, int requested, byte[] bytes, Budget budget) throws Exception {
        GuestLink link = new GuestLink(new Wire(bytes), false);
        link.setBudget(budget, "test-lane");
        Method method = GuestLink.class.getDeclaredMethod("call", int.class, int.class, int.class,
                int.class, int.class, int.class, GuestLink.Source.class, long.class);
        method.setAccessible(true);
        try {
            return (GuestLink.Answer) method.invoke(link, operation, operation == 1 ? 0 : 1,
                    operation == 1 ? 0 : 1, operation == 3 ? requested : 0,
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

    private static void accepts(String name, byte[] pixels) {
        Budget budget = new Budget();
        try {
            GuestLink.Answer answer = call(3, 1, reply(3, 0x100, 0, 1, 1, pixels, 0), budget);
            check(answer.status == 0 && Arrays.equals(answer.pixels, pixels)
                    && answer.reserved == 8 && budget.held == 8 && budget.requested == 8, name);
            budget.release("test-lane", answer.reserved);
        } catch (Exception error) {
            check(false, name + " " + error);
        }
        check(budget.held == 0, name + " charge cleanup");
    }

    private static void refuses(String name, int requested, int word, byte[] pixels) {
        Budget budget = new Budget();
        try {
            GuestLink.Answer answer = call(3, requested, reply(3, word, 0, 1, 1, pixels, 0), budget);
            budget.release("test-lane", answer.reserved);
            check(false, name);
        } catch (GuestLink.ProtocolException expected) {
            check(true, name);
        } catch (Exception error) {
            check(false, name + " wrong exception " + error);
        }
        check(budget.held == 0, name + " rollback");
    }

    static void run() throws Exception {
        accepts("opaque F16 exact storage", half(0, 0x3800, 0x3c00, 0x3c00));
        accepts("premultiplied F16 exact storage", half(1, 0x3000, 0x3400, 0x3800));
        accepts("transparent F16", half(0, 0, 0, 0));
        for (int value : new int[] {0x7e00, 0x7c00, 0x8000, 0x8001, 0x3c01}) {
            refuses("hostile half " + value, 1, 0x100, half(value, 0, 0, 0x3c00));
        }
        refuses("colour above alpha", 1, 0x100, half(0x3801, 0, 0, 0x3800));
        refuses("invalid alpha", 1, 0x100, half(0, 0, 0, 0x3c01));
        refuses("unknown colour bit", 1, 0x300, half(0, 0, 0, 0x3c00));
        refuses("unsolicited wide reply", 0, 0x100, half(0, 0, 0, 0x3c00));
        refuses("silently narrowed reply", 1, 0, new byte[] {0, 0, 0, (byte) 255});
        refuses("short wide payload", 1, 0x100, new byte[7]);
        refuses("long wide payload", 1, 0x100, new byte[9]);

        Budget noRoom = new Budget();
        noRoom.refuse = true;
        try {
            GuestLink.Answer refused = call(3, 1, reply(3, 0x100, 0, 1, 1, half(0, 0, 0, 0x3c00), 0), noRoom);
            check(refused.noBudget && refused.pixels == null && noRoom.requested == 8 && noRoom.held == 0,
                    "wide no-room drains without retaining pixels");
        } catch (GuestLink.ProtocolException error) {
            check(false, "wide no-room reply was rejected before budget handling");
        }

        Budget late = new Budget();
        try {
            GuestLink.Answer invalid = call(3, 1, reply(3, 0x100, 0, 1, 1, half(0, 0, 0, 0x3c00), 3), late);
            check(invalid.status == 3 && invalid.pixels == null && late.held == 0, "late verdict rolls back wide storage");
        } catch (GuestLink.ProtocolException error) {
            check(false, "wide late reply was rejected before its verdict");
        }

        for (int depth : new int[] {1, 2, 4, 8, 10, 12, 16}) {
            try {
                GuestLink.Answer probe = call(2, 0, reply(2, 0, (1 << 17) | depth << 8, 1, 1, new byte[0], 0), new Budget());
                check(probe.status == 0 && probe.extra == 0, "checked probe depth " + depth);
            } catch (GuestLink.ProtocolException error) {
                check(false, "checked probe depth " + depth);
            }
        }
        for (int flags : new int[] {3 << 8 | 1 << 17, 1 << 18, 16 << 8}) {
            try {
                call(2, 0, reply(2, 0, flags, 1, 1, new byte[0], 0), new Budget());
                check(false, "invalid probe flags " + flags);
            } catch (GuestLink.ProtocolException expected) {
                check(true, "invalid probe flags " + flags);
            }
        }
        System.out.println("WIDE-REPLY pass=" + passed + " fail=" + failed);
        if (failed != 0) throw new AssertionError("wide reply checks failed");
    }

    public static void main(String[] arguments) throws Exception {
        run();
    }
}
