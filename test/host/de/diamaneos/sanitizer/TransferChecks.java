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

import static de.diamaneos.sanitizer.HostChecks.check;

import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/**
 * A reply's charge on its way from one holder to the next, with a fault (an OutOfMemoryError) injected right after
 * the holder before lets go: where the reply's reservation becomes the request's charge, where the result cache
 * takes its reference, and where a handle takes the request's. Whatever fails, the pixels' bytes go back to the budget
 * once nothing holds them.
 */
final class TransferChecks {
    private TransferChecks() {
    }

    static final int SIDE = 64;
    static final long PIXELS = SIDE * SIDE * 4;

    // A fault that fires once.
    static Runnable once(AtomicBoolean armed, String where) {
        return () -> {
            if (armed.getAndSet(false)) throw new OutOfMemoryError(where + " (injected)");
        };
    }

    static Decoder.Request thumbnail(Decoder d, byte[] file) {
        if (!d.reserve("0/app", file.length)) throw new IllegalStateException("no budget for the test input");
        return d.run(new Decoder.Request(GuestLink.OP_THUMBNAIL, SIDE, SIDE, file, file.length, file.length, "0/app",
                true, System.nanoTime() / 1000000 + 5000).forUser(0));
    }

    static void run() throws Exception {
        Scheduler.Clock c = () -> System.nanoTime() / 1000000;

        // The reply's reservation, handed over by the link with the answer, fails to become the request's charge.
        HostChecks.FakeVm vm = new HostChecks.FakeVm();
        vm.always = HostChecks.thumbOk(SIDE, SIDE);
        Decoder d = new Decoder(vm, c);
        AtomicBoolean armed = new AtomicBoolean(true);
        Decoder.sChargeForTest = once(armed, "charge");
        Decoder.Request failed;
        try {
            failed = HostChecks.taken(thumbnail(d, new byte[] {1, 1}));
        } finally {
            Decoder.sChargeForTest = null;
        }
        Decoder.Request next = HostChecks.taken(thumbnail(d, new byte[] {1, 2}));
        long left = HostChecks.idleHeld(d);
        check("transfer: a fault as a reply's reservation becomes the request's charge gives the bytes back",
                !armed.get() && failed.status == Decoder.UNAVAILABLE && next.status == GuestLink.OK && left == 0,
                "status " + failed.status + ", next " + next.status + ", held after " + left);

        // The result cache's reference fails to go in with its entry.
        d = new Decoder(vm, c);
        armed.set(true);
        ResultCache.sInsertForTest = once(armed, "cache insertion");
        Decoder.Request cached;
        try {
            cached = HostChecks.taken(thumbnail(d, new byte[] {2, 1}));
        } finally {
            ResultCache.sInsertForTest = null;
        }
        left = HostChecks.idleHeld(d);
        check("transfer: a fault as the cache takes its reference gives the bytes back",
                !armed.get() && cached.status == GuestLink.OK && left == 0,
                "status " + cached.status + ", held after " + left + " of " + PIXELS);

        // A handle fails to go into the table once the request let go of its charge.
        d = new Decoder(vm, c);
        Handles handles = new Handles(d, c, 30000);
        Decoder.Request r = thumbnail(d, new byte[] {3, 1});
        armed.set(true);
        Handles.sInsertForTest = once(armed, "handle insertion");
        boolean threw = false;
        try {
            GuestLink.Answer a = r.answer;
            handles.add(new Handles.Held(1000, 0, a.pixels, a.width, a.height, a.height), r);
        } catch (OutOfMemoryError e) {
            threw = true;
        } finally {
            Handles.sInsertForTest = null;
            r.releaseCharge(); // the binder method's way out: what the request still holds goes back
        }
        left = HostChecks.idleHeld(d);
        check("transfer: a fault as a handle takes the request's charge gives the bytes back",
                threw && handles.count() == 0 && left == 0, "fault " + threw + ", handles " + handles.count()
                        + ", held after " + left + " of " + PIXELS);

        stripeChecks(c, vm);
        evictionChecks(c);
    }

    // A lane at its own limit: only its own cached pixels could make room, another lane's cached pixels stay.
    static void evictionChecks(Scheduler.Clock real) throws Exception {
        HostChecks.FakeVm big = new HostChecks.FakeVm();
        big.always = HostChecks.thumbOk(1000, 1000);
        Decoder d = new Decoder(big, real);
        for (int i = 0; i < 3; i++) {
            byte[] file = {5, (byte) i};
            d.reserve("0/b", file.length);
            HostChecks.taken(d.run(new Decoder.Request(GuestLink.OP_THUMBNAIL, 1000, 1000, file, file.length,
                    file.length, "0/b", true, HostChecks.FAR).forUser(0)));
        }
        long cached = d.cacheBytes();
        long own = Decoder.MAX_LANE_BYTES - (1 << 20);
        boolean first = d.reserve("0/a", own, Decoder.FOR_INPUT);
        boolean more = d.reserve("0/a", 2 << 20, Decoder.FOR_INPUT);
        long cachedAfter = d.cacheBytes();
        if (first) d.release("0/a", own);
        if (more) d.release("0/a", 2 << 20);
        check("transfer: a lane at its own limit keeps other lanes' cached pixels", first && !more
                && cached >= 3L * 4000000 && cachedAfter == cached && HostChecks.idleHeld(d) == 0,
                "own " + first + ", more " + more + ", cached " + cached + ", after the refusal " + cachedAfter);
    }

    // A stripe read of a handle that is released or expires while the stripe is copied: the pixels stay charged
    // until the copy is done, and go back after.
    static void stripeChecks(Scheduler.Clock real, HostChecks.FakeVm vm) throws Exception {
        for (boolean expiry : new boolean[] {false, true}) {
            AtomicLong now = new AtomicLong(1000);
            Decoder d = new Decoder(vm, real);
            Handles handles = new Handles(d, now::get, 30000);
            Decoder.Request r = thumbnail(d, new byte[] {4, (byte) (expiry ? 1 : 0)});
            GuestLink.Answer a = r.answer;
            long h = handles.add(new Handles.Held(1000, 0, a.pixels, a.width, a.height, 8), r);
            r.releaseCharge();
            d.clearCache();
            long before = d.held();
            java.util.concurrent.CountDownLatch inCopy = new java.util.concurrent.CountDownLatch(1);
            java.util.concurrent.CountDownLatch go = new java.util.concurrent.CountDownLatch(1);
            Handles.sCopyForTest = () -> {
                inCopy.countDown();
                ReadChecks.await(go);
            };
            byte[][] got = new byte[1][];
            long during;
            Thread reader = new Thread(() -> got[0] = handles.stripe(h, 1000, 1, false));
            Thread other = new Thread(() -> {
                if (expiry) {
                    now.addAndGet(30001);
                    handles.expire();
                } else {
                    handles.release(h, 1000);
                }
            });
            try {
                reader.start();
                ReadChecks.await(inCopy);
                Handles.sCopyForTest = null;
                other.start();
                other.join(300);
                during = d.held();
            } finally {
                Handles.sCopyForTest = null;
                go.countDown();
            }
            reader.join(5000);
            other.join(5000);
            long after = d.held();
            check("transfer: a stripe read while its handle " + (expiry ? "expires" : "is released")
                    + " keeps the pixels charged until the copy is done", before == PIXELS && during == PIXELS
                    && got[0] != null && got[0].length == 8 * SIDE * 4 && after == 0 && handles.count() == 0,
                    "held before " + before + ", during the copy " + during + ", after " + after + ", stripe "
                            + (got[0] != null ? got[0].length : -1) + " bytes");
        }
    }
}
