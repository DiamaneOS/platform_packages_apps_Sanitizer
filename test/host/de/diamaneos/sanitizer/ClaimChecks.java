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

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.concurrent.atomic.AtomicBoolean;

/** Faults at dequeue must leave a worker responsible for the request and its turn. */
final class ClaimChecks {
    static Object field(Object o, String name) throws Exception {
        Field f = o.getClass().getDeclaredField(name);
        f.setAccessible(true);
        return f.get(o);
    }

    static void run() throws Exception {
        workerStartup();
        arrivalsKeepLaneOrder();
        cleanupKeepsQueueCounts();
        for (boolean small : new boolean[] {false, true}) one(small, false);
        one(true, true);
    }

    static void workerStartup() throws Exception {
        AtomicBoolean armed = new AtomicBoolean(true);
        Decoder.sWorkerForTest = () -> {
            if (armed.compareAndSet(true, false)) throw new OutOfMemoryError("initial request holder (injected)");
        };
        HostChecks.FakeVm vm = new HostChecks.FakeVm();
        vm.always = HostChecks.thumbOk(8, 8);
        Scheduler.Clock clock = () -> System.nanoTime() / 1000000;
        Decoder d = new Decoder(vm, clock);
        int status;
        try {
            byte[] file = {72, 1};
            d.reserve("0/startup", file.length);
            status = HostChecks.taken(d.run(new Decoder.Request(GuestLink.OP_THUMBNAIL, 8, 8, file, file.length,
                    file.length, "0/startup", true, clock.now() + 1500).forUser(0))).status;
            d.clearCache();
        } finally {
            Decoder.sWorkerForTest = null;
        }
        check("claim: failure to allocate the initial request holder never retires a lane",
                !armed.get() && status == GuestLink.OK && HostChecks.idleHeld(d) == 0,
                "fault " + !armed.get() + ", status " + status + ", held " + d.held());
    }

    static void arrivalsKeepLaneOrder() throws Exception {
        Scheduler queue = new Scheduler();
        Decoder.Request first = new Decoder.Request(GuestLink.OP_PING, 0, 0, null, 0, 0, "a", true, Long.MAX_VALUE);
        Decoder.Request other = new Decoder.Request(GuestLink.OP_PING, 0, 0, null, 0, 0, "b", true, Long.MAX_VALUE);
        Decoder.Request later = new Decoder.Request(GuestLink.OP_PING, 0, 0, null, 0, 0, "a", true, Long.MAX_VALUE);
        queue.offer(first);
        queue.offer(other);
        queue.offer(later);
        check("claim: arrival in an existing lane preserves dispatch rotation",
                queue.take() == first && queue.take() == other && queue.take() == later && queue.size() == 0,
                "the first lane stays first and rotates only when served");
    }

    static void cleanupKeepsQueueCounts() throws Exception {
        Scheduler queue = new Scheduler();
        Decoder.Request first = new Decoder.Request(GuestLink.OP_PING, 0, 0, null, 0, 0, "a", true, Long.MAX_VALUE);
        queue.offer(first);
        java.util.concurrent.atomic.AtomicReference<Scheduler.Job> claimed = new java.util.concurrent.atomic.AtomicReference<>();
        Scheduler.sCleanupForTest = () -> { throw new OutOfMemoryError("dequeued lane cleanup (injected)"); };
        boolean failed = false;
        try {
            queue.poll(j -> true, claimed::set);
        } catch (OutOfMemoryError e) {
            failed = true;
        } finally {
            Scheduler.sCleanupForTest = null;
        }
        int after = queue.size();
        int admitted = 0;
        for (int i = 0; i < Scheduler.MAX_PER_LANE; i++) {
            if (queue.offer(new Decoder.Request(GuestLink.OP_PING, 0, 0, null, 0, 0, "a", true, Long.MAX_VALUE))) admitted++;
        }
        check("claim: fallible lane cleanup preserves worker custody and all queue capacity",
                failed && claimed.get() == first && after == 0 && admitted == Scheduler.MAX_PER_LANE,
                "fault " + failed + ", claimed " + (claimed.get() == first) + ", queued after " + after
                + ", admitted later " + admitted);
    }

    static void one(boolean small, boolean abandoned) throws Exception {
        Scheduler.Clock clock = () -> System.nanoTime() / 1000000;
        HostChecks.FakeVm vm = new HostChecks.FakeVm();
        vm.lanes = small;
        vm.countStarts = true;
        vm.always = HostChecks.thumbOk(8, 8);
        vm.smallAlways = HostChecks.thumbOk(8, 8);
        Decoder d = new Decoder(vm, clock);
        byte[] first = {71, 1};
        d.reserve("0/start", first.length);
        HostChecks.taken(d.run(new Decoder.Request(GuestLink.OP_THUMBNAIL, 8, 8, first, first.length,
                first.length, "0/start", true, clock.now() + 3000).forUser(0)));
        d.clearCache();
        byte[] file = {71, 2};
        String lane = "10/turn";
        d.reserve(lane, file.length);
        Decoder.Request target = new Decoder.Request(GuestLink.OP_THUMBNAIL, 8, 8, file, file.length,
                file.length, lane, false, clock.now() + 3000).forUser(10);
        AtomicBoolean faulted = new AtomicBoolean();
        AtomicBoolean sent = new AtomicBoolean();
        Decoder.sDequeuedForTest = r -> {
            if (r == target && !abandoned && faulted.compareAndSet(false, true)) {
                throw new OutOfMemoryError("claim after dequeue (injected)");
            }
        };
        Decoder.sAllSentForTest = (generation, r) -> {
            if (r == target) sent.set(true);
        };
        boolean finished;
        int status;
        long held;
        try {
            Object users = field(d, "mUsers");
            synchronized (users) {
                Method offer = Decoder.class.getDeclaredMethod("offer", Scheduler.class, Decoder.Request.class);
                offer.setAccessible(true);
                offer.invoke(d, field(d, small ? "mSmall" : "mScheduler"), target);
                Field age = Decoder.Request.class.getDeclaredField("mFirstQueuedAt");
                age.setAccessible(true);
                age.setLong(target, clock.now() - Decoder.BACKGROUND_SWITCH_MILLIS - 1);
                if (abandoned) target.abandon();
            }
            finished = target.await(clock);
            byte[] other = {71, 3};
            d.reserve("11/ordinary", other.length);
            status = HostChecks.taken(d.run(new Decoder.Request(GuestLink.OP_THUMBNAIL, 8, 8, other,
                    other.length, other.length, "11/ordinary", true, clock.now() + 1500).forUser(11))).status;
            d.clearCache();
            HostChecks.waitFor(() -> d.held() == 0, 500);
            held = d.held();
        } finally {
            Decoder.sDequeuedForTest = null;
            Decoder.sAllSentForTest = null;
        }
        check("claim: " + (abandoned ? "an abandoned" : "a faulted") + " turn member leaves the "
                + (small ? "small" : "big") + " lane and frees its input", finished && !sent.get()
                && (abandoned || faulted.get()) && status == GuestLink.OK && held == 0,
                "finished " + finished + ", fault " + faulted.get() + ", sent " + sent.get()
                + ", other status " + status + ", held " + held);
    }
}
