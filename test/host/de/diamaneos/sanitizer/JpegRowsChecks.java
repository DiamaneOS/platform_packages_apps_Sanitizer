/* Copyright (C) 2026 DiamaneOS */
package de.diamaneos.sanitizer;

import java.io.IOException;
import java.security.MessageDigest;

/**
 * Host checks of the one-pass JPEG rows (GuestLink.OP_JPEG_ROWS, JpegRows, Handles): the rows as the VM sent them,
 * each stripe once and in order, the end byte only after a clean trailer, and every way out (close at every stripe,
 * wrong or stale index, another caller, release, expiry, deadline, malformed reply, broken link) ending the request,
 * dropping or restarting the link as it must, and giving every byte of budget and the admission slot back.
 */
public final class JpegRowsChecks {
    static int pass, fail;
    static final int W = 1024, H = 300; // 64 rows a stripe: 5 stripes, the last one short
    static final Scheduler.Clock CLOCK = () -> System.nanoTime() / 1_000_000;

    static void check(boolean ok, String what) {
        if (ok) pass++;
        else {
            fail++;
            System.out.println("FAIL " + what);
        }
    }

    static byte[] pixels(int w, int h, int seed) {
        byte[] p = new byte[w * h * 4];
        java.util.Random random = new java.util.Random(seed);
        random.nextBytes(p);
        for (int i = 3; i < p.length; i += 4) p[i] = (byte) 255;
        return p;
    }

    static byte[] reply(int w, int h, byte[] rows, int trailer) {
        return HostChecks.cat(HostChecks.reply(GuestLink.REPLY_MAGIC, 0, GuestLink.FORMAT_JPEG, w, h, 0, rows.length),
                rows, HostChecks.end(trailer));
    }

    // A link whose rows stop coming after n bytes: the reads wait for their deadline.
    static final class Stalled implements GuestLink.Channel {
        final HostChecks.FakeChannel mServed;
        int mLeft;

        Stalled(byte[] reply, int n) {
            mServed = new HostChecks.FakeChannel(reply);
            mLeft = n;
        }

        @Override public int read(byte[] b, int off, int len, long deadline) throws IOException {
            if (mLeft == 0) {
                long wait = deadline - CLOCK.now();
                if (wait > 0) try { Thread.sleep(wait); } catch (InterruptedException e) { /* deadline below */ }
                throw new java.io.InterruptedIOException("deadline");
            }
            int k = mServed.read(b, off, Math.min(len, mLeft), deadline);
            mLeft -= k;
            return k;
        }

        @Override public void write(byte[] b, int off, int len, long deadline) {}

        @Override public void close() {}
    }

    static final class Run {
        final HostChecks.FakeVm vm = new HostChecks.FakeVm();
        final Decoder decoder;
        final Handles handles;
        final String lane = "?gate:uid10185";
        final int[] left = new int[1];
        final java.util.List<Long> made = new java.util.ArrayList<>();

        Run(Object reply) {
            vm.always = reply instanceof byte[] ? reply : null;
            if (reply instanceof GuestLink.Channel) vm.script.add(reply);
            vm.lanes = true;
            decoder = new Decoder(vm, CLOCK);
            handles = new Handles(decoder, CLOCK, 30_000);
        }

        Decoder.Request start(int w, int h, long millis, int user) {
            byte[] input = {(byte) 0xff, (byte) 0xd8, 1, 2, 3};
            check(decoder.admit(lane), "admitted");
            Decoder.Request r = new Decoder.Request(GuestLink.OP_JPEG_ROWS, w, h, input, input.length, 0, lane, true,
                    CLOCK.now() + millis).forUser(user);
            Decoder.Request done = decoder.run(r);
            if (done.rows == null || !done.rows.keepLane(() -> { left[0]++; decoder.leave(lane); })) {
                left[0]++;
                decoder.leave(lane);
            }
            return done;
        }

        long handle(Decoder.Request r, int uid) {
            Handles.Held h = new Handles.Held(uid, 0, null, r.rows.width, r.rows.height, r.rows.stripeRows);
            h.rows = r.rows;
            long handle = handles.add(h, r);
            r.releaseCharge();
            made.add(handle);
            return handle;
        }

        // The request left the VM: the lane thread gave the admission slot back, once.
        boolean idle() throws InterruptedException {
            for (int i = 0; i < 300 && left[0] == 0; i++) Thread.sleep(10);
            Thread.sleep(20);
            return left[0] == 1;
        }

        // Every handle released: no byte of budget is held any more.
        boolean freed() {
            for (long h : made) handles.release(h, 1000);
            return handles.count() == 0 && decoder.held() == 0 && decoder.laneHeld(lane) == 0;
        }
    }

    static String sha(byte[] b, int off, int n) throws Exception {
        MessageDigest d = MessageDigest.getInstance("SHA-256");
        d.update(b, off, n);
        return java.util.HexFormat.of().formatHex(d.digest());
    }

    public static void main(String[] args) throws Exception {
        Decoder.sLimits = HostChecks.NO_IDLE_RESTARTS;
        byte[] rows = pixels(W, H, 20261128);
        int stride = W * 4, stripeRows = JpegRows.STRIPE_BYTES / stride, stripes = (H + stripeRows - 1) / stripeRows;

        // Every stripe in order with the VM's exact bytes, then the end byte, the link kept in step, nothing held.
        for (int trailer : new int[] {GuestLink.OK, GuestLink.INCOMPLETE, GuestLink.MALFORMED}) {
            Run run = new Run(reply(W, H, rows, trailer));
            Decoder.Request r = run.start(W, H, 10_000, 10);
            check(r.rows != null && r.status == GuestLink.OK, "stream handed over, trailer " + trailer);
            long handle = run.handle(r, 1000);
            MessageDigest all = MessageDigest.getInstance("SHA-256");
            boolean same = true;
            for (int i = 0; i < stripes; i++) {
                byte[] s = run.handles.stripe(handle, 1000, i, false);
                int n = Math.min(stripeRows, H - i * stripeRows) * stride;
                same &= s != null && s.length == n && sha(s, 0, n).equals(sha(rows, i * stripeRows * stride, n));
                if (s != null) all.update(s);
            }
            check(same && java.util.Arrays.equals(all.digest(), MessageDigest.getInstance("SHA-256").digest(rows)),
                    "every stripe and the whole image are the VM's rows, trailer " + trailer);
            byte[] end = run.handles.stripe(handle, 1000, stripes, false);
            int expected = trailer == GuestLink.OK ? 0 : trailer == GuestLink.INCOMPLETE ? 2 : 3;
            check(end != null && end.length == 1 && end[0] == expected, "end byte after the trailer " + trailer);
            check(run.idle(), "request ended and slot given back once, trailer " + trailer);
            check(run.freed() && run.vm.drops == 0 && run.vm.stops == 0 && run.vm.smallLinks == 0,
                    "budget back, link kept, big lane only, trailer " + trailer);
        }

        // Cancellation at every stripe: a release ends the request, drops the link and holds nothing.
        for (int k = 0; k <= stripes; k++) {
            Run run = new Run(reply(W, H, rows, GuestLink.OK));
            Decoder.Request r = run.start(W, H, 10_000, 10);
            long handle = run.handle(r, 1000);
            for (int i = 0; i < k; i++) run.handles.stripe(handle, 1000, i, false);
            run.handles.release(handle, 1000);
            check(run.idle() && run.vm.drops == 1 && run.handles.count() == 0,
                    "release after " + k + " stripes ends the request and drops the link");
            check(run.handles.stripe(handle, 1000, k, false) == null, "stale handle after release, at " + k);
        }

        // Wrong order, a repeated index and another caller's uid end the stream (no rows to the wrong reader).
        for (int[] bad : new int[][] {{1, 1000}, {-1, 1000}, {0, 1001}}) {
            Run run = new Run(reply(W, H, rows, GuestLink.OK));
            Decoder.Request r = run.start(W, H, 10_000, 10);
            long handle = run.handle(r, 1000);
            if (bad[0] == -1) {
                run.handles.stripe(handle, 1000, 0, false);
                bad[0] = 0; // the same index again
            }
            check(run.handles.stripe(handle, bad[1], bad[0], false) == null, "refused read " + bad[0] + "/" + bad[1]);
            if (bad[1] == 1000) {
                check(run.handles.stripe(handle, 1000, bad[0] + 1, false) == null && run.idle() && run.vm.drops == 1,
                        "a read out of order ends the stream");
                check(run.freed(), "nothing held after a refused read");
            } else {
                check(run.handles.stripe(handle, 1000, 0, false) != null, "another caller's read takes nothing");
                run.handles.release(handle, 1000);
                check(run.idle(), "owner's release still ends it");
            }
        }

        // The caller never reads: the stream ends at its deadline, the request with it.
        {
            Run run = new Run(reply(W, H, rows, GuestLink.OK));
            long started = CLOCK.now();
            Decoder.Request r = run.start(W, H, 400, 10);
            run.handle(r, 1000);
            check(run.idle() && CLOCK.now() - started < 3000 && run.vm.drops == 1, "withheld reads end at the deadline");
            check(run.freed(), "nothing held after the deadline");
        }

        // A late read: the VM stops sending after two stripes, the read ends at the deadline, the stream with it.
        {
            Run run = new Run(new Stalled(reply(W, H, rows, GuestLink.OK), 32 + 2 * stripeRows * stride));
            Decoder.Request r = run.start(W, H, 500, 10);
            long handle = run.handle(r, 1000);
            boolean got = run.handles.stripe(handle, 1000, 0, false) != null
                    && run.handles.stripe(handle, 1000, 1, false) != null;
            long t = CLOCK.now();
            check(got && run.handles.stripe(handle, 1000, 2, false) == null && CLOCK.now() - t < 2000,
                    "a stalled VM fails the read at the deadline");
            check(run.idle() && run.freed(), "stalled stream ends the request, nothing held");
        }

        // The table is never held while a stream read waits.
        {
            Run run = new Run(new Stalled(reply(W, H, rows, GuestLink.OK), 32));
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
            check(run.idle(), "the released stream ends");
        }

        // Expiry of the handle ends the stream too.
        {
            Run run = new Run(reply(W, H, rows, GuestLink.OK));
            Handles shortLived = new Handles(run.decoder, CLOCK, 100);
            Decoder.Request r = run.start(W, H, 10_000, 10);
            Handles.Held h = new Handles.Held(1000, 0, null, W, H, r.rows.stripeRows);
            h.rows = r.rows;
            long handle = shortLived.add(h, r);
            r.releaseCharge();
            Thread.sleep(200);
            shortLived.expire();
            check(handle != 0 && run.idle() && shortLived.count() == 0, "an expired handle ends its stream");
        }

        // Malformed replies: a pixel not opaque restarts the VM, a header of another size or a failure after the
        // pixels never hands out an end byte.
        {
            byte[] bad = rows.clone();
            bad[stride * stripeRows * 2 + 7] = 0; // stripe 2, pixel 1 alpha
            Run run = new Run(reply(W, H, bad, GuestLink.OK));
            Decoder.Request r = run.start(W, H, 10_000, 10);
            long handle = run.handle(r, 1000);
            boolean first = run.handles.stripe(handle, 1000, 0, false) != null
                    && run.handles.stripe(handle, 1000, 1, false) != null;
            check(first && run.handles.stripe(handle, 1000, 2, false) == null, "a translucent row is refused");
            check(run.idle() && run.vm.stops == 1 && run.freed(), "a broken row stream restarts the VM");
        }
        {
            Run run = new Run(reply(W, H + 1, pixels(W, H + 1, 1), GuestLink.OK));
            Decoder.Request r = run.start(W, H, 10_000, 10);
            check(r.rows == null && r.status == Decoder.UNAVAILABLE && run.idle(), "a reply of another size is refused");
        }
        {
            Run run = new Run(reply(W, H, rows, GuestLink.INTERNAL));
            Decoder.Request r = run.start(W, H, 10_000, 10);
            long handle = run.handle(r, 1000);
            for (int i = 0; i < stripes; i++) run.handles.stripe(handle, 1000, i, false);
            check(run.handles.stripe(handle, 1000, stripes, false) == null && run.idle(),
                    "a worker failing after the pixels gives no end byte");
            check(run.freed(), "nothing held after a late failure");
        }
        {
            Run run = new Run(HostChecks.failure(GuestLink.UNSUPPORTED));
            Decoder.Request r = run.start(W, H, 10_000, 10);
            check(r.rows == null && r.status == GuestLink.UNSUPPORTED && run.idle() && run.vm.drops == 0,
                    "an ineligible image is refused before any pixel");
        }

        // The link breaks mid-stream (the VM went down, another lane restarted it): the read fails, nothing held.
        {
            byte[] whole = reply(W, H, rows, GuestLink.OK);
            HostChecks.FakeVm[] vmRef = new HostChecks.FakeVm[1];
            GuestLink.Channel breaking = new GuestLink.Channel() {
                final HostChecks.FakeChannel served = new HostChecks.FakeChannel(whole, 32 + stride * stripeRows);
                @Override public int read(byte[] b, int off, int len, long deadline) throws IOException {
                    int k = served.read(b, off, len, deadline);
                    if (k > 0) return k;
                    vmRef[0].startedAgain();
                    throw new IOException("connection reset");
                }
                @Override public void write(byte[] b, int off, int len, long deadline) {}
                @Override public void close() {}
            };
            Run run = new Run(breaking);
            vmRef[0] = run.vm;
            Decoder.Request r = run.start(W, H, 10_000, 10);
            long handle = run.handle(r, 1000);
            check(run.handles.stripe(handle, 1000, 0, false) != null
                    && run.handles.stripe(handle, 1000, 1, false) == null, "a broken link fails the next read");
            check(run.idle() && run.vm.stops == 0 && run.freed(), "another start's restart is no verdict on this VM");
        }

        // No room for the stream's stripe: NO_ROOM before any pixel, the link dropped.
        {
            Run run = new Run(reply(W, H, rows, GuestLink.OK));
            check(run.decoder.reserve(run.lane, Decoder.MAX_LANE_BYTES, Decoder.FOR_INPUT), "lane filled");
            Decoder.Request r = run.start(W, H, 10_000, 10);
            check(r.rows == null && r.status == Decoder.NO_ROOM && run.left[0] == 1 && run.vm.drops == 1,
                    "no room is NO_ROOM, the link dropped");
            run.decoder.release(run.lane, Decoder.MAX_LANE_BYTES);
            check(run.decoder.held() == 0, "no room leaves nothing held");
        }

        // Never cached: the same image twice is two VM requests. Users are kept apart: another user's request
        // waits until the stream ended. A caller holds at most Handles.PER_CALLER of them.
        {
            Run run = new Run(reply(W, H, rows, GuestLink.OK));
            run.vm.countStarts = true;
            java.util.List<Integer> sent = java.util.Collections.synchronizedList(new java.util.ArrayList<>());
            Decoder.sAllSentForTest = (generation, request) -> sent.add(request.user);
            Decoder.Request a = run.start(W, H, 10_000, 10);
            long handle = run.handle(a, 1000);
            Thread other = new Thread(() -> run.start(W, H, 10_000, 11));
            other.start();
            Thread.sleep(300);
            check(sent.size() == 1, "another user's request waits while the stream runs");
            run.handles.release(handle, 1000);
            other.join(10_000);
            check(sent.size() == 2 && sent.get(1) == 11, "it runs once the stream ended, not from a cache");
            Decoder.sAllSentForTest = null;
            Thread.sleep(200);
            int held = 0;
            for (int i = 0; i < Handles.PER_CALLER + 1; i++) {
                Run one = new Run(reply(W, H, rows, GuestLink.OK));
                Decoder.Request r = one.start(W, H, 10_000, 10);
                Handles.Held h = new Handles.Held(1000, 0, null, W, H, r.rows.stripeRows);
                h.rows = r.rows;
                if (run.handles.add(h, r) != 0) held++;
                else r.rows.close();
                r.releaseCharge();
            }
            check(held == Handles.PER_CALLER, "a caller's streams count against its handle quota: " + held);
        }

        System.out.println("JPEG-ROWS pass=" + pass + " fail=" + fail);
        System.exit(fail == 0 ? 0 : 1);
    }
}
