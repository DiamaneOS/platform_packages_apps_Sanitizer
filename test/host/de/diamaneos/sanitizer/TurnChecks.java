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
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Background work of another user is never kept out for good: while one user, or two users in turn, always have a
 * request they wait on queued, a background request of a third user gets a turn once it waited
 * Decoder.BACKGROUND_SWITCH_MILLIS (plus the requests in the VM, the stop and the start).
 */
final class TurnChecks {
    private TurnChecks() {
    }

    // Keeps two requests of each user waiting on the VM (urgent per-user thumbnails) until stopped.
    static Thread[] busy(Decoder d, int[] users, AtomicBoolean stop, AtomicInteger answered) {
        Thread[] t = new Thread[users.length * 2];
        for (int i = 0; i < t.length; i++) {
            int user = users[i / 2];
            int k = i;
            t[i] = new Thread(() -> {
                for (int n = 0; !stop.get(); n++) {
                    byte[] file = {(byte) k, (byte) n, (byte) (n >> 8), 3};
                    String lane = user + "/files" + (k % 2);
                    if (!d.reserve(lane, file.length)) continue;
                    Decoder.Request r = d.run(new Decoder.Request(GuestLink.OP_THUMBNAIL, 8, 8, file, file.length,
                            file.length, lane, true, HostChecks.FAR).forUser(user));
                    if (r.status == GuestLink.OK) answered.incrementAndGet();
                }
            });
            t[i].start();
        }
        return t;
    }

    static void one(String what, int[] urgentUsers) throws Exception {
        AtomicLong clock = new AtomicLong(1000);
        Scheduler.Clock c = clock::get;
        Thread ticker = new Thread(() -> {
            try {
                for (;;) {
                    Thread.sleep(5);
                    clock.addAndGet(50); // ten times real time
                }
            } catch (InterruptedException e) {
                // done
            }
        });
        ticker.setDaemon(true);
        ticker.start();
        Decoder.sLimits = HostChecks.NO_IDLE_RESTARTS;
        AtomicBoolean stop = new AtomicBoolean();
        try {
            HostChecks.FakeVm vm = new HostChecks.FakeVm();
            vm.countStarts = true;
            vm.alwaysMade = () -> new IsolationChecks.SlowChannel(HostChecks.thumbOk(8, 8), 10);
            Decoder d = new Decoder(vm, c);
            AtomicInteger answered = new AtomicInteger();
            Thread[] users = busy(d, urgentUsers, stop, answered);
            Thread.sleep(200);
            int[] st = HostChecks.unset(1);
            long[] waited = {-1};
            long t0 = clock.get();
            Thread bg = new Thread(() -> {
                byte[] file = {9, 9, 9};
                if (!d.reserve("10/scan", file.length)) return;
                Decoder.Request r = d.run(new Decoder.Request(GuestLink.OP_THUMBNAIL, 8, 8, file, file.length,
                        file.length, "10/scan", false, HostChecks.FAR).forUser(10));
                st[0] = r.status;
                waited[0] = clock.get() - t0;
            });
            bg.start();
            bg.join(Decoder.BACKGROUND_SWITCH_MILLIS / 10 + 3000); // real time: the fake clock runs ten times faster
            int before = answered.get();
            boolean stillBusy = HostChecks.waitFor(() -> answered.get() > before, 3000);
            stop.set(true);
            for (Thread t : users) t.join(30000);
            bg.join(30000);
            check("turns: " + what, st[0] == GuestLink.OK && stillBusy && waited[0] >= 0
                    && waited[0] < Decoder.BACKGROUND_SWITCH_MILLIS + 10000, "background status " + st[0]
                    + ", waited " + waited[0] + " ms (fake clock), users still served after " + stillBusy
                    + ", switches " + d.switches());
        } finally {
            stop.set(true);
            ticker.interrupt();
            Decoder.sLimits = Decoder.DEFAULT_LIMITS;
        }
    }

    static void run() throws Exception {
        one("aged background work of another user gets a turn while one user always waits on a request",
                new int[] {0});
        one("aged background work of another user gets a turn while two users in turn wait on requests",
                new int[] {0, 11});
    }
}
