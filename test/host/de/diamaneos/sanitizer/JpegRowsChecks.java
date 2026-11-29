/* Copyright (C) 2026 DiamaneOS */
package de.diamaneos.sanitizer;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * Host checks of the one-pass JPEG rows (GuestLink.OP_JPEG_ROWS, JpegRows, Handles, Decoder.runAdmitted): the VM's
 * rows each stripe once and in order, the end byte only after a clean trailer, the big lane kept until the stream ends
 * whoever else waits, a worker's verdict after the header as a normal verdict with its strike, and every way out
 * ending the request and giving every byte and the admission back. Part of HostChecks.
 */
final class JpegRowsChecks {
    private static int passed, failed;
    static final int W = 1024, H = 300; // 64 rows a stripe: 5 stripes, the last one short
    static final int STRIDE = W * 4, STRIPE_ROWS = JpegRows.STRIPE_BYTES / STRIDE;
    static final Scheduler.Clock CLOCK = () -> System.nanoTime() / 1_000_000;

    private static void check(boolean ok, String what) {
        if (ok) passed++;
        else {
            failed++;
            System.out.println("FAIL " + what);
        }
    }

    static byte pixel(int x, int y, int c) {
        return c == 3 ? (byte) 255 : (byte) (x * 7 + y * 13 + c * 29);
    }

    static byte[] rows(int w, int first, int last) {
        byte[] p = new byte[(last - first) * w * 4];
        for (int y = first; y < last; y++) for (int x = 0; x < w; x++) for (int c = 0; c < 4; c++) {
            p[((y - first) * w + x) * 4 + c] = pixel(x, y, c);
        }
        return p;
    }

    /** A VM link that answers what it is asked: op 10 for the whole image, a small region or thumbnail, a ping. */
    static final class RowsChannel implements GuestLink.Channel {
        final int width, height, zeroFrom, trailer, stallAfter;
        final java.util.List<int[]> asked;
        private final byte[] mHead = new byte[32];
        private int mHeadAt;
        private HostChecks.FakeChannel mOut;
        private int mServed;

        RowsChannel(int width, int height, int zeroFrom, int trailer, int stallAfter, java.util.List<int[]> asked) {
            this.width = width;
            this.height = height;
            this.zeroFrom = zeroFrom;
            this.trailer = trailer;
            this.stallAfter = stallAfter;
            this.asked = asked;
        }

        @Override public int read(byte[] b, int off, int len, long deadline) throws IOException {
            if (mOut == null) {
                ByteBuffer h = ByteBuffer.wrap(mHead).order(ByteOrder.LITTLE_ENDIAN);
                int op = h.getInt(4), a0 = h.getInt(8), a1 = h.getInt(12);
                asked.add(new int[] {op, a0, a1});
                byte[] reply;
                if (op == GuestLink.OP_JPEG_ROWS) {
                    byte[] p = rows(width, 0, height);
                    if (zeroFrom >= 0) java.util.Arrays.fill(p, zeroFrom * width * 4, p.length, (byte) 0);
                    reply = HostChecks.cat(HostChecks.reply(GuestLink.REPLY_MAGIC, 0, GuestLink.FORMAT_JPEG, width, a1, 0,
                            p.length), p, HostChecks.end(trailer));
                } else if (op == GuestLink.OP_PING) {
                    reply = HostChecks.cat(HostChecks.reply(GuestLink.REPLY_MAGIC, 0, 0, 0, 0, 2, 0), HostChecks.end(0));
                } else {
                    reply = HostChecks.thumbOk(8, 8);
                }
                mOut = new HostChecks.FakeChannel(reply);
            }
            if (stallAfter >= 0 && mServed >= stallAfter) {
                long wait = deadline - CLOCK.now();
                if (wait > 0) try { Thread.sleep(wait); } catch (InterruptedException e) { /* the deadline below */ }
                throw new java.io.InterruptedIOException("deadline");
            }
            int k = mOut.read(b, off, stallAfter >= 0 ? Math.min(len, stallAfter - mServed) : len, deadline);
            mServed += k;
            return k;
        }

        @Override public void write(byte[] b, int off, int len, long deadline) {
            int k = Math.min(len, mHead.length - mHeadAt);
            if (k > 0) System.arraycopy(b, off, mHead, mHeadAt, k);
            mHeadAt += Math.max(k, 0);
        }

        @Override public void close() {}
    }

    static final class Run {
        final HostChecks.FakeVm vm = new HostChecks.FakeVm();
        final Decoder decoder;
        final Handles handles;
        final String lane = "?gate:uid10185";
        final java.util.List<Long> made = new java.util.ArrayList<>();
        final java.util.List<int[]> asked = java.util.Collections.synchronizedList(new java.util.ArrayList<>());

        Run(int height, int zeroFrom, int trailer, int stallAfter) {
            vm.alwaysMade = () -> new RowsChannel(W, height, zeroFrom, trailer, stallAfter, asked);
            vm.lanes = true;
            vm.countStarts = true;
            decoder = new Decoder(vm, CLOCK);
            handles = new Handles(decoder, CLOCK, 30_000);
        }

        Run() {
            this(H, -1, GuestLink.OK, -1);
        }

        Decoder.Request start(int w, int h, long millis, int user, byte[] input) {
            return start(w, h, millis, user, input, lane);
        }

        Decoder.Request start(int w, int h, long millis, int user, byte[] input, String requestLane) {
            check(decoder.admit(requestLane), "admitted");
            Decoder.Request r = new Decoder.Request(GuestLink.OP_JPEG_ROWS, w, h, input, input.length, 0, requestLane,
                    true, CLOCK.now() + millis).forUser(user);
            return decoder.runAdmitted(r);
        }

        Decoder.Request start(int w, int h, long millis, int user) {
            return start(w, h, millis, user, new byte[] {(byte) 0xff, (byte) 0xd8, 1, 2, 3});
        }

        long handle(Decoder.Request r, int uid) {
            Handles.Held h = new Handles.Held(uid, 0, null, r.rows.width, r.rows.height, r.rows.stripeRows);
            h.rows = r.rows;
            long handle = handles.add(h, r);
            r.releaseCharge();
            made.add(handle);
            return handle;
        }

        // The stream ended: its admission was given back.
        boolean idle() throws InterruptedException {
            for (int i = 0; i < 400 && decoder.active(lane) != 0; i++) Thread.sleep(10);
            return decoder.active(lane) == 0;
        }

        // Every handle released: no byte of budget held, no admission left.
        boolean freed() throws InterruptedException {
            for (long h : made) handles.release(h, 1000);
            decoder.clearCache(); // other requests' kept answers
            for (int i = 0; i < 200 && decoder.held() != 0; i++) Thread.sleep(10);
            for (int i = 0; i < 200 && decoder.active(lane) != 0; i++) Thread.sleep(10);
            return handles.count() == 0 && decoder.held() == 0 && decoder.laneHeld(lane) == 0
                    && decoder.active(lane) == 0;
        }

        long rows10() {
            return asked.stream().filter(a -> a[0] == GuestLink.OP_JPEG_ROWS).count();
        }

        // A small region of another request of user `user`, in lane `requestLane`: its status and time.
        long[] region(int user, String requestLane) {
            long t = CLOCK.now();
            Decoder.Request asked = new Decoder.Request(GuestLink.OP_REGION, 0, 0, new byte[2 << 20], 2 << 20, 0,
                    requestLane, true, CLOCK.now() + 20_000).forUser(user);
            asked.c = 8;
            asked.d = 8;
            asked.e = 1;
            Decoder.Request r = decoder.run(asked);
            r.releaseCharge();
            return new long[] {r.status, CLOCK.now() - t};
        }
    }

    static boolean readAll(Run run, long handle, int height, long pauseMillis) throws InterruptedException {
        int stripes = (height + STRIPE_ROWS - 1) / STRIPE_ROWS;
        boolean same = true;
        for (int i = 0; i < stripes; i++) {
            byte[] s = run.handles.stripe(handle, 1000, i, false);
            int first = i * STRIPE_ROWS, last = Math.min(height, first + STRIPE_ROWS);
            same &= s != null && java.util.Arrays.equals(s, rows(W, first, last));
            if (pauseMillis > 0) Thread.sleep(pauseMillis);
        }
        byte[] end = run.handles.stripe(handle, 1000, stripes, false);
        return same && end != null && end.length == 1 && end[0] == 0;
    }

    static void run() throws Exception {
        Decoder.Limits limits = Decoder.sLimits;
        Decoder.sLimits = HostChecks.NO_IDLE_RESTARTS;
        try {
            checks();
        } finally {
            Decoder.sLimits = limits;
            Decoder.sAllSentForTest = null;
        }
        System.out.println("JPEG-ROWS pass=" + passed + " fail=" + failed);
        if (failed != 0) throw new AssertionError("JPEG rows checks failed");
    }

    private static void checks() throws Exception {
        int stripes = (H + STRIPE_ROWS - 1) / STRIPE_ROWS;

        // Every stripe in order with the VM's exact bytes, then the end byte, the link kept, nothing held.
        for (int trailer : new int[] {GuestLink.OK, GuestLink.INCOMPLETE, GuestLink.MALFORMED}) {
            Run run = new Run(H, -1, trailer, -1);
            Decoder.Request r = run.start(W, H, 10_000, 10);
            check(r.rows != null && r.status == GuestLink.OK, "stream handed over, trailer " + trailer);
            long handle = run.handle(r, 1000);
            boolean same = true;
            for (int i = 0; i < stripes; i++) {
                int first = i * STRIPE_ROWS, last = Math.min(H, first + STRIPE_ROWS);
                same &= java.util.Arrays.equals(run.handles.stripe(handle, 1000, i, false), rows(W, first, last));
            }
            check(same, "every stripe is the VM's rows, trailer " + trailer);
            byte[] end = run.handles.stripe(handle, 1000, stripes, false);
            int expected = trailer == GuestLink.OK ? 0 : trailer == GuestLink.INCOMPLETE ? 2 : 3;
            check(end != null && end.length == 1 && end[0] == expected, "end byte after the trailer " + trailer);
            check(run.idle(), "request ended and slot given back once, trailer " + trailer);
            check(run.freed() && run.vm.drops == 0 && run.vm.stops == 0 && run.vm.smallLinks == 0 && run.rows10() == 1,
                    "budget back, link kept, big lane only, one request, trailer " + trailer);
        }

        // Image heights of the form k * m + 1 (the last stripe one row) and k * m.
        for (int height : new int[] {STRIPE_ROWS + 1, 3 * STRIPE_ROWS + 1, 3 * STRIPE_ROWS, 2 * STRIPE_ROWS - 1}) {
            Run run = new Run(height, -1, GuestLink.OK, -1);
            Decoder.Request r = run.start(W, height, 10_000, 10);
            check(r.rows != null && readAll(run, run.handle(r, 1000), height, 0) && run.idle() && run.freed(),
                    "height " + height + ": every stripe, the end byte, nothing held");
        }

        // Cancellation at every stripe: a release ends the request, drops the link and holds nothing.
        for (int k = 0; k <= stripes; k++) {
            Run run = new Run();
            Decoder.Request r = run.start(W, H, 10_000, 10);
            long handle = run.handle(r, 1000);
            for (int i = 0; i < k; i++) run.handles.stripe(handle, 1000, i, false);
            run.handles.release(handle, 1000);
            check(run.idle() && run.handles.count() == 0, "release after " + k + " stripes ends the request");
            check(run.handles.stripe(handle, 1000, k, false) == null && run.freed(), "stale handle after release, at " + k);
        }

        // Wrong order, a repeated index and another caller's uid: nothing to the wrong reader.
        for (int[] bad : new int[][] {{1, 1000}, {-1, 1000}, {0, 1001}}) {
            Run run = new Run();
            Decoder.Request r = run.start(W, H, 10_000, 10);
            long handle = run.handle(r, 1000);
            if (bad[0] == -1) {
                run.handles.stripe(handle, 1000, 0, false);
                bad[0] = 0;
            }
            check(run.handles.stripe(handle, bad[1], bad[0], false) == null, "refused read " + bad[0] + "/" + bad[1]);
            if (bad[1] == 1000) {
                check(run.handles.stripe(handle, 1000, bad[0] + 1, false) == null && run.idle() && run.freed(),
                        "a read out of order ends the stream, nothing held");
            } else {
                check(run.handles.stripe(handle, 1000, 0, false) != null, "another caller's read takes nothing");
                check(run.freed() && run.idle(), "the owner's release still ends it");
            }
        }

        // The stream keeps the big lane until it ends, whoever waits: every pixel stripe read at once, a pause of a
        // second and a half, then the trailer still reads as the end byte. Another request, of the same user and of
        // another user, is served only after that.
        for (int otherUser : new int[] {10, 11}) {
            Run run = new Run();
            Decoder.Request r = run.start(W, H, 20_000, 10);
            long handle = run.handle(r, 1000);
            long[][] other = new long[1][];
            long[] served = new long[1];
            Thread waiting = new Thread(() -> {
                try {
                    Thread.sleep(150);
                } catch (InterruptedException ignored) {
                }
                other[0] = run.region(otherUser, otherUser == 10 ? run.lane : "?gate:uid10186");
                served[0] = CLOCK.now();
            });
            waiting.start();
            boolean same = true;
            for (int i = 0; i < stripes; i++) {
                int first = i * STRIPE_ROWS;
                same &= java.util.Arrays.equals(run.handles.stripe(handle, 1000, i, false),
                        rows(W, first, Math.min(H, first + STRIPE_ROWS)));
            }
            Thread.sleep(1500);
            byte[] end = run.handles.stripe(handle, 1000, stripes, false);
            long trailerRead = CLOCK.now();
            waiting.join(10_000);
            check(same && end != null && end.length == 1 && end[0] == 0 && run.rows10() == 1,
                    "the trailer after a pause is the end byte, one pass, user " + otherUser);
            check(other[0] != null && other[0][0] == GuestLink.OK && served[0] >= trailerRead - 50,
                    "the other request waits for the stream's end, user " + otherUser);
            check(run.idle() && run.freed(), "nothing held after the stream and the request after it, user " + otherUser);
        }

        // A caller that stops reading: the stream ends at its deadline with everything back, and the lane serves others.
        {
            Run run = new Run();
            Decoder.Request r = run.start(W, H, 1_500, 10);
            long handle = run.handle(r, 1000);
            check(run.handles.stripe(handle, 1000, 0, false) != null, "the first stripe");
            long[] other = run.region(10, run.lane);
            check(run.idle() && other[0] == GuestLink.OK && other[1] >= 1000, "a stream nobody reads ends at its deadline: "
                    + "a region took " + other[1] + " ms");
            check(run.handles.stripe(handle, 1000, 1, false) == null && run.freed(), "nothing held after the deadline");
        }

        // A stalled VM: the read ends at the stripe's deadline, the stream with it.
        {
            Run run = new Run(H, -1, GuestLink.OK, 32 + 2 * STRIPE_ROWS * STRIDE);
            Decoder.Request r = run.start(W, H, 1_500, 10);
            long handle = run.handle(r, 1000);
            boolean got = run.handles.stripe(handle, 1000, 0, false) != null
                    && run.handles.stripe(handle, 1000, 1, false) != null;
            long t = CLOCK.now();
            check(got && run.handles.stripe(handle, 1000, 2, false) == null && CLOCK.now() - t < 3000,
                    "a stalled VM fails the read by its deadline");
            check(run.idle() && run.freed(), "a stalled stream ends, nothing held");
        }

        // The table is never held while a stream read waits.
        {
            Run run = new Run(H, -1, GuestLink.OK, 32);
            Decoder.Request r = run.start(W, H, 1500, 10);
            long handle = run.handle(r, 1000);
            Thread reader = new Thread(() -> run.handles.stripe(handle, 1000, 0, false));
            reader.start();
            Thread.sleep(100);
            long t = CLOCK.now();
            run.handles.release(handle, 1000);
            int count = run.handles.count();
            check(CLOCK.now() - t < 200 && count == 0, "release does not wait for a read under way");
            reader.join(5000);
            check(run.idle() && run.freed(), "the released stream ends");
        }

        // Expiry of the handle ends the stream too.
        {
            Run run = new Run();
            Handles shortLived = new Handles(run.decoder, CLOCK, 100);
            Decoder.Request r = run.start(W, H, 10_000, 10);
            Handles.Held h = new Handles.Held(1000, 0, null, W, H, r.rows.stripeRows);
            h.rows = r.rows;
            long handle = shortLived.add(h, r);
            r.releaseCharge();
            Thread.sleep(200);
            shortLived.expire();
            check(handle != 0 && run.idle() && shortLived.count() == 0 && run.freed(), "an expired handle ends its stream");
        }

        // A worker that ends after the header (the broker keeps the length with zeros): a normal verdict on the link
        // it leaves in step, never a VM restart. INTERNAL twice is a strike each, then INVALID at once from the cache.
        // INVALID is kept at once. Zeros with a clean trailer break the protocol.
        {
            Run run = new Run(H, 2 * STRIPE_ROWS + 5, GuestLink.INTERNAL, -1);
            byte[] input = {(byte) 0xff, (byte) 0xd8, 9, 9, 9};
            for (int round = 0; round < 2; round++) {
                Decoder.Request r = run.start(W, H, 10_000, 10, input);
                long handle = run.handle(r, 1000);
                boolean first = run.handles.stripe(handle, 1000, 0, false) != null
                        && run.handles.stripe(handle, 1000, 1, false) != null;
                check(first && run.handles.stripe(handle, 1000, 2, false) == null, "the zero tail is no stripe, round "
                        + round);
                run.handles.release(handle, 1000);
            }
            Thread.sleep(200);
            check(run.vm.stops == 0 && run.vm.drops == 0, "a worker death after the header restarts no VM: stops "
                    + run.vm.stops + " drops " + run.vm.drops);
            long sent = run.rows10();
            Decoder.Request third = run.start(W, H, 10_000, 10, input);
            check(third.rows == null && third.status == GuestLink.INVALID && run.rows10() == sent,
                    "two worker deaths on the file: INVALID at once, nothing sent (status " + third.status + ")");
            check(run.freed(), "nothing held after the strikes");
        }
        {
            Run run = new Run(H, 3 * STRIPE_ROWS, GuestLink.INVALID, -1);
            byte[] input = {(byte) 0xff, (byte) 0xd8, 8, 8, 8};
            Decoder.Request r = run.start(W, H, 10_000, 10, input);
            long handle = run.handle(r, 1000);
            for (int i = 0; i < 3; i++) run.handles.stripe(handle, 1000, i, false);
            check(run.handles.stripe(handle, 1000, 3, false) == null, "an INVALID worker gives no fourth stripe");
            run.handles.release(handle, 1000);
            Thread.sleep(200);
            long sent = run.rows10();
            Decoder.Request again = run.start(W, H, 10_000, 10, input);
            check(again.status == GuestLink.INVALID && run.rows10() == sent && run.vm.stops == 0,
                    "an INVALID verdict after the header is kept for the file");
            check(run.freed(), "nothing held after the verdict");
        }
        {
            Run run = new Run(H, 2 * STRIPE_ROWS, GuestLink.OK, -1);
            Decoder.Request r = run.start(W, H, 10_000, 10);
            long handle = run.handle(r, 1000);
            run.handles.stripe(handle, 1000, 0, false);
            run.handles.stripe(handle, 1000, 1, false);
            check(run.handles.stripe(handle, 1000, 2, false) == null && run.idle() && run.vm.stops == 1,
                    "zeros with a clean trailer break the protocol: the VM restarts");
            check(run.freed(), "nothing held after the broken reply");
        }

        // A header of another size, an ineligible image, a link that breaks with another start's restart, no room.
        {
            Run run = new Run();
            run.vm.alwaysMade = () -> new RowsChannel(W, H + 1, -1, GuestLink.OK, -1, run.asked);
            Decoder.Request r = run.start(W, H + 7, 10_000, 10);
            check(r.rows == null && r.status == Decoder.UNAVAILABLE && run.vm.stops == 1,
                    "a reply of another size is refused, the VM not trusted");
            check(run.freed(), "nothing held after another size");
        }
        {
            Run run = new Run();
            run.vm.alwaysMade = null;
            run.vm.always = HostChecks.failure(GuestLink.UNSUPPORTED);
            Decoder.Request r = run.start(W, H, 10_000, 10);
            check(r.rows == null && r.status == GuestLink.UNSUPPORTED && run.vm.drops == 0 && run.freed(),
                    "an ineligible image is refused before any pixel");
        }
        {
            Run run = new Run();
            byte[] whole = HostChecks.cat(HostChecks.reply(GuestLink.REPLY_MAGIC, 0, GuestLink.FORMAT_JPEG, W, H, 0,
                    H * STRIDE), rows(W, 0, H), HostChecks.end(0));
            run.vm.alwaysMade = () -> new GuestLink.Channel() {
                final HostChecks.FakeChannel served = new HostChecks.FakeChannel(whole, 32 + STRIDE * STRIPE_ROWS);
                @Override public int read(byte[] b, int off, int len, long deadline) throws IOException {
                    int k = served.read(b, off, len, deadline);
                    if (k > 0) return k;
                    run.vm.startedAgain();
                    throw new IOException("connection reset");
                }
                @Override public void write(byte[] b, int off, int len, long deadline) {}
                @Override public void close() {}
            };
            Decoder.Request r = run.start(W, H, 10_000, 10);
            long handle = run.handle(r, 1000);
            check(run.handles.stripe(handle, 1000, 0, false) != null
                    && run.handles.stripe(handle, 1000, 1, false) == null, "a broken link fails the next read");
            check(run.idle() && run.vm.stops == 0 && run.freed(), "another start's restart is no verdict on this VM");
        }
        {
            Run run = new Run();
            check(run.decoder.reserve(run.lane, Decoder.MAX_LANE_BYTES, Decoder.FOR_INPUT), "lane filled");
            Decoder.Request r = run.start(W, H, 10_000, 10);
            check(r.rows == null && r.status == Decoder.NO_ROOM && run.idle() && run.vm.drops == 1,
                    "no room is NO_ROOM, the link dropped");
            run.decoder.release(run.lane, Decoder.MAX_LANE_BYTES);
            check(run.freed(), "no room leaves nothing held");
        }

        // The size rule, as vm/proto.h: at most 100 Mi pixels, so the payload with a colour description fits 31 bits.
        check(GuestLink.rowsSizeOk(8160, 6144) && GuestLink.rowsSizeOk(10240, 10240)
                && !GuestLink.rowsSizeOk(10240, 10241) && !GuestLink.rowsSizeOk(9616, 55831)
                && !GuestLink.rowsSizeOk(23015, 23327) && !GuestLink.rowsSizeOk(0, 100)
                && !GuestLink.rowsSizeOk(65536, 1), "a stream is at most 100 Mi pixels");

        // Never cached: the same image of the same user twice is two VM requests. A caller holds at most
        // Handles.PER_CALLER streams.
        {
            Run run = new Run();
            byte[] input = {(byte) 0xff, (byte) 0xd8, 7, 7, 7};
            for (int i = 0; i < 2; i++) {
                Decoder.Request r = run.start(W, H, 10_000, 10, input);
                long handle = run.handle(r, 1000);
                readAll(run, handle, H, 0);
                run.handles.release(handle, 1000);
            }
            check(run.rows10() == 2, "the same image twice is two passes: " + run.rows10());
            check(run.freed(), "nothing held after two passes");
            int held = 0;
            for (int i = 0; i < Handles.PER_CALLER + 1; i++) {
                Run one = new Run();
                Decoder.Request r = one.start(W, H, 10_000, 10);
                Handles.Held h = new Handles.Held(1000, 0, null, W, H, r.rows.stripeRows);
                h.rows = r.rows;
                if (run.handles.add(h, r) != 0) held++;
                else r.rows.close();
                r.releaseCharge();
            }
            check(held == Handles.PER_CALLER, "a caller's streams count against its handle quota: " + held);
        }
    }

    private JpegRowsChecks() {
    }
}
