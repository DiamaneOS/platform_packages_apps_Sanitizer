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

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

/**
 * One charge per pixel allocation for its whole life: a reply's pixels stay charged while the waiting caller gets
 * them, while a handle or the result cache holds them, once however many hold them, and go back with the last one.
 * Several replies in flight while their handles are not made yet, a cache hit, handles released, expired and refused,
 * the cache cleared, a caller that gave up or was interrupted, and the cache making room for a request.
 */
final class BudgetChecks {
    private BudgetChecks() {
    }

    static final int SIDE = 64;
    static final long PIXELS = SIDE * SIDE * 4;

    static Decoder.Request thumbnail(Decoder d, byte[] file, String lane, long deadline) {
        if (!d.reserve(lane, file.length)) throw new IllegalStateException("no budget for the test input");
        return d.run(new Decoder.Request(GuestLink.OP_THUMBNAIL, SIDE, SIDE, file, file.length, file.length, lane,
                true, deadline).forUser(0));
    }

    static Handles.Held held(int uid, Decoder.Request r) {
        GuestLink.Answer a = r.answer;
        return new Handles.Held(uid, 0, a.pixels, a.width, a.height, a.height);
    }

    static void run() throws Exception {
        AtomicLong clock = new AtomicLong(1000);
        Scheduler.Clock c = clock::get;
        HostChecks.FakeVm vm = new HostChecks.FakeVm();
        vm.always = HostChecks.thumbOk(SIDE, SIDE);
        Decoder d = new Decoder(vm, c);
        Handles handles = new Handles(d, c, 30000);

        // Four replies in flight: back with their callers, no handle made yet. Their pixels are charged, once each,
        // although the cache holds them too.
        List<Decoder.Request> got = java.util.Collections.synchronizedList(new ArrayList<>());
        List<Thread> threads = new ArrayList<>();
        for (int i = 0; i < 4; i++) {
            byte[] file = {(byte) (60 + i), 9};
            Thread t = new Thread(() -> got.add(thumbnail(d, file, "0/app", HostChecks.FAR)));
            t.start();
            threads.add(t);
        }
        for (Thread t : threads) t.join(10000);
        long inHandOver = d.held();
        // The handles take over the requests' charges: no second charge.
        long[] made = new long[4];
        for (int i = 0; i < 4; i++) {
            Decoder.Request r = got.get(i);
            made[i] = handles.add(held(1000, r), r);
        }
        long withHandles = d.held();
        // A cache hit of the first file for another app of the same user: one more reference, not another charge.
        Decoder.Request hit = thumbnail(d, new byte[] {60, 9}, "0/other", HostChecks.FAR);
        long hitHandle = handles.add(held(1001, hit), hit);
        long withHit = d.held();
        // The handles go: the cache still holds the pixels, so they stay charged. Cleared: nothing left.
        for (long h : made) handles.release(h, 1000);
        handles.release(hitHandle, 1001);
        long cacheOnly = d.held();
        long cacheBytes = d.cacheBytes();
        d.clearCache();
        long cleared = d.held();
        check("budget: replies stay charged once through hand-over, handles and cache, until the last goes",
                got.size() == 4 && inHandOver == 4 * PIXELS && withHandles == 4 * PIXELS && withHit == 4 * PIXELS
                        && cacheOnly == 4 * PIXELS && cacheBytes >= 4 * PIXELS && cleared == 0,
                "in hand-over " + inHandOver + ", with handles " + withHandles + ", with a cache hit " + withHit
                        + ", cache only " + cacheOnly + " (cache " + cacheBytes + "), cleared " + cleared + ", of "
                        + 4 * PIXELS + " per stage");

        // Handles that expire give their charge back. A caller past PER_CALLER handles is refused, and the refused
        // request's charge goes back at once.
        d.clearCache();
        List<Long> kept = new ArrayList<>();
        int refused = 0;
        for (int i = 0; i <= Handles.PER_CALLER; i++) {
            Decoder.Request r = thumbnail(d, new byte[] {(byte) i, 7, 7}, "0/app", HostChecks.FAR);
            long h = handles.add(held(1002, r), r);
            r.releaseCharge(); // a refused request's charge goes back with it
            if (h == 0) refused++; else kept.add(h);
        }
        d.clearCache();
        long beforeExpiry = d.held();
        clock.addAndGet(30001);
        handles.expire();
        check("budget: handles past their cap are refused, expired handles give their pixels back",
                refused == 1 && kept.size() == Handles.PER_CALLER && beforeExpiry == Handles.PER_CALLER * PIXELS
                        && d.held() == 0 && handles.count() == 0, "refused " + refused + ", held before expiry "
                        + beforeExpiry + ", after " + d.held());

        // A caller that gave up before the reply came (its deadline), and one interrupted: the reply's pixels go
        // back once nothing holds them, the cache's own reference aside.
        HostChecks.FakeVm slow = new HostChecks.FakeVm();
        HostChecks.HeldChannel late = new HostChecks.HeldChannel(HostChecks.thumbOk(SIDE, SIDE));
        slow.script.add(late);
        slow.always = HostChecks.thumbOk(SIDE, SIDE);
        Scheduler.Clock real = () -> System.nanoTime() / 1000000;
        Decoder d2 = new Decoder(slow, real);
        Decoder.Request gaveUp = thumbnail(d2, new byte[] {1, 2, 3}, "0/app", real.now() + 300);
        late.release.countDown();
        boolean back = HostChecks.waitFor(() -> d2.held() == PIXELS && d2.cacheBytes() > 0, 3000);
        d2.clearCache();
        long afterGiveUp = d2.held();
        HostChecks.HeldChannel late2 = new HostChecks.HeldChannel(HostChecks.thumbOk(SIDE, SIDE));
        slow.script.add(late2);
        Decoder.Request[] interrupted = new Decoder.Request[1];
        Thread waiter = new Thread(() -> interrupted[0] = thumbnail(d2, new byte[] {4, 5, 6}, "0/app",
                HostChecks.FAR));
        waiter.start();
        Thread.sleep(100);
        waiter.interrupt();
        waiter.join(5000);
        late2.release.countDown();
        HostChecks.waitFor(() -> d2.cacheBytes() > 0, 3000);
        d2.clearCache();
        boolean backAfterInterrupt = HostChecks.waitFor(() -> d2.held() == 0, 3000);
        check("budget: a reply whose caller gave up or was interrupted goes back with its last reference",
                gaveUp.status == Decoder.UNAVAILABLE && back && afterGiveUp == 0 && interrupted[0] != null
                        && interrupted[0].status == Decoder.UNAVAILABLE && backAfterInterrupt, "gave up "
                        + gaveUp.status + ", held while cached " + back + ", after " + afterGiveUp
                        + ", interrupted " + (interrupted[0] != null ? interrupted[0].status : "none") + ", after "
                        + d2.held());

        // The cache's own pixels make room for a request: a lane near its share gets it once the cache let go.
        HostChecks.FakeVm full = new HostChecks.FakeVm();
        full.always = HostChecks.thumbOk(1000, 1000); // 4 MB each, about the cache's largest entry
        Decoder d3 = new Decoder(full, c);
        for (int i = 0; i < 5; i++) {
            byte[] file = {(byte) (90 + i)};
            d3.reserve("0/app", file.length);
            HostChecks.taken(d3.run(new Decoder.Request(GuestLink.OP_THUMBNAIL, 1000, 1000, file, file.length,
                    file.length, "0/app", true, HostChecks.FAR).forUser(0)));
        }
        long cachedBefore = d3.held();
        long ask = Decoder.MAX_LANE_BYTES - (1 << 20);
        boolean room = d3.reserve("0/app", ask, Decoder.FOR_INPUT);
        long cachedAfter = d3.cacheBytes();
        if (room) d3.release("0/app", ask);
        d3.clearCache();
        check("budget: pixels only the cache holds make room for a request", cachedBefore >= 5L * 4000000 && room
                && d3.held() == 0 && d3.refusals()[Decoder.FOR_INPUT] == 0, "cached " + cachedBefore + ", room "
                + room + ", cache after " + cachedAfter);

        // The cache counts an animation's frame durations as memory it keeps.
        GuestLink.Answer frames = new GuestLink.Answer();
        frames.pixels = new byte[16];
        frames.durations = new int[1024];
        check("budget: the cache counts frame durations", ResultCache.sizeOf(frames) == 1024 + 16 + 4096,
                "size " + ResultCache.sizeOf(frames));
    }
}
