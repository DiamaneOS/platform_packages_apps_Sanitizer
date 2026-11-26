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
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

/** An actual waiting caller expires while the small worker still owns an onward transfer. */
final class OnwardDeadlineChecks {
    static void run() throws Exception {
        HostChecks.FakeVm vm = new HostChecks.FakeVm();
        vm.lanes = vm.countStarts = vm.answerPings = true;
        vm.smallAlways = HostChecks.cat(HostChecks.reply(GuestLink.REPLY_MAGIC, GuestLink.BIG_LANE, 0, 0, 0, 0, 0), HostChecks.end(GuestLink.BIG_LANE));
        vm.always = HostChecks.thumbOk(8, 8);
        Decoder decoder = new Decoder(vm);
        long now = System.nanoTime() / 1000000;
        byte[] input = {42, 1}; decoder.reserve("0/deadline", input.length);
        Decoder.Request request = new Decoder.Request(GuestLink.OP_THUMBNAIL, 8, 8, input, input.length,
                input.length, "0/deadline", true, now + 500).forUser(0);
        CountDownLatch onward = new CountDownLatch(1), release = new CountDownLatch(1), callerDone = new CountDownLatch(1);
        AtomicReference<Thread> small = new AtomicReference<>();
        AtomicReference<Decoder.Request> returned = new AtomicReference<>();
        AtomicInteger finishes = new AtomicInteger();
        var oldSent = Decoder.sAllSentForTest;
        var oldFault = LifecycleFaults.sForTest;
        var oldFinished = Scheduler.sFinishedForTest;
        Decoder.sAllSentForTest = (generation, job) -> { if (job == request) small.set(Thread.currentThread()); };
        LifecycleFaults.sForTest = point -> {
            if (point.equals("onward") && Thread.currentThread() == small.get()) {
                onward.countDown();
                try { if (!release.await(2, TimeUnit.SECONDS)) throw new AssertionError("onward release missing"); }
                catch (InterruptedException e) { throw new AssertionError(e); }
            }
        };
        Scheduler.sFinishedForTest = job -> { if (job == request) finishes.incrementAndGet(); };
        Thread caller = new Thread(() -> {
            try { returned.set(HostChecks.taken(decoder.run(request))); }
            finally { callerDone.countDown(); }
        });
        try {
            caller.start();
            boolean reached = onward.await(1, TimeUnit.SECONDS);
            boolean expired = callerDone.await(1, TimeUnit.SECONDS);
            check("onward deadline: a real caller abandons while transfer custody stays with the small lane",
                    reached && expired && returned.get().status == Decoder.UNAVAILABLE && request.abandoned()
                    && finishes.get() == 0 && decoder.held() == input.length,
                    "reached " + reached + ", caller returned " + expired + ", finishes " + finishes + ", held " + decoder.held());
            release.countDown();
            long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(1);
            while (finishes.get() == 0 && System.nanoTime() < end) Thread.sleep(2);
            check("onward deadline: the expired transfer finishes once without a big-lane send",
                    finishes.get() == 1 && vm.links == 0 && decoder.held() == 0,
                    "finishes " + finishes + ", big links " + vm.links + ", held " + decoder.held());
        } finally {
            release.countDown(); caller.join(2000);
            Decoder.sAllSentForTest = oldSent; LifecycleFaults.sForTest = oldFault; Scheduler.sFinishedForTest = oldFinished;
        }
        byte[] later = {42, 2}; decoder.reserve("10/deadline", later.length);
        Decoder.Request fresh = HostChecks.taken(decoder.run(new Decoder.Request(GuestLink.OP_THUMBNAIL, 8, 8,
                later, later.length, later.length, "10/deadline", true, System.nanoTime() / 1000000 + 3000).forUser(10)));
        decoder.clearCache();
        check("onward deadline: both persistent lanes still serve a fresh user's request",
                fresh.status == GuestLink.OK && vm.links > 0 && vm.smallLinks > 1 && decoder.held() == 0,
                "status " + fresh.status + ", held " + decoder.held());
    }
}
