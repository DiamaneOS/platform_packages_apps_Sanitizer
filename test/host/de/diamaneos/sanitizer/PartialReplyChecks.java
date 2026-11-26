/* Copyright (C) 2026 DiamaneOS */
package de.diamaneos.sanitizer;

import java.io.IOException;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;

/** Actual wire parsing, exact wide storage charges and hostile half values. */
public final class PartialReplyChecks {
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
            return (GuestLink.Answer) method.invoke(link, operation, operation == 1 || operation == 7 ? 0 : 1,
                    operation == 1 || operation == 7 ? 0 : 1, operation == 7 ? 1 : operation == 3 ? requested : 0,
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

    private static int sourceError(GuestLink.Answer answer) {
        try { return answer.getClass().getDeclaredField("sourceError").getInt(answer); }
        catch (ReflectiveOperationException missing) { return 0; }
    }

    static void run() throws Exception {
        for (int operation : new int[] {3, 7}) {
            for (int format : new int[] {0, 1}) {
                for (int verdict : new int[] {7, 8}) {
                    Budget budget = new Budget();
                    byte[] pixels = format == 0 ? new byte[] {1, 2, 3, (byte) 255}
                            : half(1, 0x3000, 0x3800, 0x3c00);
                    try {
                        GuestLink.Answer answer = call(operation, format,
                                reply(operation, format << 8, 0, 1, 1, pixels, verdict), budget);
                        check(answer.status == 0 && sourceError(answer) == verdict - 5
                                && Arrays.equals(answer.pixels, pixels) && answer.reserved == pixels.length
                                && budget.held == pixels.length, "typed partial " + operation + "/" + format + "/" + verdict);
                        budget.release("test-lane", answer.reserved);
                    } catch (Exception error) {
                        check(false, "typed partial " + operation + "/" + format + "/" + verdict + " " + error);
                    }
                    check(budget.held == 0, "partial storage transfer or rollback");
                }
            }
        }
        for (int verdict : new int[] {7, 8}) {
            Budget budget = new Budget();
            budget.refuse = true;
            try {
                GuestLink.Answer answer = call(3, 0, reply(3, 0, 0, 1, 1,
                        new byte[] {1, 2, 3, (byte) 255}, verdict), budget);
                check(answer.noBudget && answer.pixels == null && sourceError(answer) == 0
                        && budget.held == 0, "no-room skips partial pixels without changing the file verdict");
            } catch (Exception error) { check(false, "no-room partial drain " + error); }
        }
        for (int verdict : new int[] {3, 4, 5, 9}) {
            Budget budget = new Budget();
            try {
                GuestLink.Answer answer = call(3, 0, reply(3, 0, 0, 1, 1,
                        new byte[] {1, 2, 3, (byte) 255}, verdict), budget);
                check(verdict != 9 && answer.status == verdict && answer.pixels == null
                        && sourceError(answer) == 0 && budget.held == 0, "failed worker stays failed " + verdict);
            } catch (GuestLink.ProtocolException expected) {
                check(verdict == 9 && budget.held == 0, "unknown end verdict refused");
            }
        }
        for (int format : new int[] {0, 1}) {
            Budget budget = new Budget();
            byte[] hostile = format == 0 ? new byte[] {2, 0, 0, 1} : half(0x3c00, 0, 0, 0);
            try {
                call(3, format, reply(3, format << 8, 0, 1, 1, hostile, 7), budget);
                check(false, "partial cannot bypass pixel validation");
            } catch (GuestLink.ProtocolException expected) {
                check(budget.held == 0, "hostile partial pixels refused and rolled back");
            }
        }
        for (int format : new int[] {6, 7, 8, 9}) {
            byte[] unsupportedPartial = reply(3, 0, 0, 1, 1, new byte[] {0, 0, 0, (byte) 255}, 7);
            ByteBuffer.wrap(unsupportedPartial).order(ByteOrder.LITTLE_ENDIAN).putInt(8, format);
            Budget budget = new Budget();
            try {
                GuestLink.Answer answer = call(3, 0, unsupportedPartial, budget);
                budget.release("test-lane", answer.reserved);
                check(false, "unsupported partial format " + format);
            } catch (GuestLink.ProtocolException expected) {
                check(budget.held == 0, "unsupported partial format refused " + format);
            }
            budget = new Budget();
            budget.refuse = true;
            try {
                call(3, 0, unsupportedPartial, budget);
                check(false, "skipped unsupported partial format " + format);
            } catch (GuestLink.ProtocolException expected) {
                check(budget.held == 0, "skipped unsupported partial format refused " + format);
            }
        }
        try {
            call(5, 0, reply(5, 0, 0, 1, 1, new byte[] {0, 0, 0, (byte) 255}, 7), new Budget());
            check(false, "test hook cannot admit partial image verdict");
        } catch (GuestLink.ProtocolException expected) { check(true, "partial test hook refused"); }
        byte[] failedProbe = reply(1, 0, 0, 0, 0, new byte[0], 7);
        ByteBuffer.wrap(failedProbe).order(ByteOrder.LITTLE_ENDIAN).putInt(4, 7);
        try {
            GuestLink.Answer answer = call(2, 0, failedProbe, new Budget());
            check(answer.status == 3 && sourceError(answer) == 2 && answer.pixels == null,
                    "early incomplete probe carries no pixels");
        } catch (Exception error) { check(false, "early incomplete probe " + error); }

        byte[] frame = ByteBuffer.allocate(12).order(ByteOrder.LITTLE_ENDIAN)
                .putInt(0).putInt(50).put(new byte[] {0, 0, 0, (byte) 255}).array();
        try {
            call(6, 0, reply(6, 0, 1, 1, 1, frame, 7), new Budget());
            check(false, "partial animation verdict is not admitted");
        } catch (GuestLink.ProtocolException expected) { check(true, "partial animation verdict refused"); }
        System.out.println("PARTIAL-REPLY pass=" + passed + " fail=" + failed);
        if (failed != 0) throw new AssertionError("partial reply checks failed");
    }

    public static void main(String[] arguments) throws Exception { run(); }
}
