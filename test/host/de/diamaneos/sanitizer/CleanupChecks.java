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

/**
 * A request's end on its lane thread with a fault in it: the cache insertion fails (an OutOfMemoryError injected
 * into ResultCache.put). The caller still gets its answer at once, nothing stays charged, and the lane serves the
 * next request.
 */
final class CleanupChecks {
    private CleanupChecks() {
    }

    static void run() throws Exception {
        Scheduler.Clock c = () -> System.nanoTime() / 1000000; // real time
        for (boolean lanes : new boolean[] {false, true}) {
            HostChecks.FakeVm vm = new HostChecks.FakeVm();
            vm.lanes = lanes;
            vm.always = HostChecks.thumbOk(8, 8);
            vm.smallAlways = HostChecks.thumbOk(8, 8);
            Decoder d = new Decoder(vm, c);
            int[] st = HostChecks.unset(2);
            long[] took = new long[2];
            ResultCache.sPutForTest = () -> {
                throw new OutOfMemoryError("cache insertion (injected)");
            };
            try {
                for (int i = 0; i < 2; i++) {
                    if (i == 1) ResultCache.sPutForTest = null;
                    int at = i;
                    byte[] file = {(byte) (30 + i), 1};
                    Thread t = new Thread(() -> {
                        long t0 = System.nanoTime();
                        if (!d.reserve("0/a", file.length)) return;
                        // The caller waits at most 3 s.
                        Decoder.Request r = HostChecks.taken(d.run(new Decoder.Request(GuestLink.OP_THUMBNAIL, 8, 8,
                                file, file.length, file.length, "0/a", true, c.now() + 3000).forUser(0)));
                        st[at] = r.status;
                        took[at] = (System.nanoTime() - t0) / 1000000;
                    });
                    t.start();
                    t.join(6000);
                }
            } finally {
                ResultCache.sPutForTest = null;
            }
            check("cleanup: a failed cache insertion still answers, frees and keeps the lane" + (lanes ? ", two lanes"
                    : ""), st[0] == GuestLink.OK && took[0] < 2000 && st[1] == GuestLink.OK
                    && HostChecks.idleHeld(d) == 0,
                    "statuses " + java.util.Arrays.toString(st) + ", answered in " + java.util.Arrays.toString(took)
                            + " ms, held " + d.held());
        }
        ledgerFault(c);
        stopFault(c);
    }

    // The ledger fails as the small lane gives back a request's input in its final cleanup: the caller still gets its
    // answer, the lane serves the next request, and the ledger's total and the lane's share still agree.
    static void ledgerFault(Scheduler.Clock c) throws Exception {
        HostChecks.FakeVm vm = new HostChecks.FakeVm();
        vm.lanes = true;
        vm.always = HostChecks.thumbOk(8, 8);
        vm.smallAlways = HostChecks.thumbOk(8, 8);
        Decoder d = new Decoder(vm, c);
        java.util.concurrent.atomic.AtomicBoolean armed = new java.util.concurrent.atomic.AtomicBoolean(true);
        int[] st = HostChecks.unset(2);
        long[] took = new long[2];
        Decoder.sReleaseForTest = () -> {
            if (armed.getAndSet(false)) throw new OutOfMemoryError("ledger (injected)");
        };
        try {
            for (int i = 0; i < 2; i++) {
                int at = i;
                byte[] file = {(byte) (50 + i), 1};
                if (!d.reserve("0/a", file.length)) break;
                long t0 = System.nanoTime();
                Decoder.Request r = HostChecks.taken(d.run(new Decoder.Request(GuestLink.OP_THUMBNAIL, 8, 8, file,
                        file.length, file.length, "0/a", true, c.now() + 3000).forUser(0)));
                st[at] = r.status;
                took[at] = (System.nanoTime() - t0) / 1000000;
            }
        } finally {
            Decoder.sReleaseForTest = null;
        }
        d.clearCache();
        long held = d.held();
        long lane = d.laneHeld("0/a");
        check("cleanup: a ledger fault in a request's final cleanup keeps the lane and the ledger whole",
                !armed.get() && st[0] == GuestLink.OK && took[0] < 2000 && st[1] == GuestLink.OK && held == 0 && lane == 0,
                "statuses " + java.util.Arrays.toString(st) + ", answered in " + java.util.Arrays.toString(took)
                        + " ms, held " + held + ", the lane's share " + lane);
    }

    // The VM's stop fails during a switch of user: the switch is tried again, the other user's request is answered
    // in a fresh VM start, and nothing of it goes into the start that held the first user's per-user content.
    static void stopFault(Scheduler.Clock c) throws Exception {
        HostChecks.FakeVm vm = new HostChecks.FakeVm();
        vm.countStarts = true;
        vm.always = HostChecks.thumbOk(8, 8);
        Decoder d = new Decoder(vm, c);
        java.util.Map<Integer, java.util.Set<Integer>> sent = new java.util.HashMap<>();
        Decoder.sSentForTest = (generation, user) -> {
            synchronized (sent) {
                sent.computeIfAbsent(generation, g -> new java.util.TreeSet<>()).add(user);
            }
        };
        int[] st = HostChecks.unset(2);
        try {
            byte[] first = {60, 1};
            d.reserve("0/a", first.length);
            st[0] = HostChecks.taken(d.run(new Decoder.Request(GuestLink.OP_THUMBNAIL, 8, 8, first, first.length,
                    first.length, "0/a", true, c.now() + 3000).forUser(0))).status;
            vm.stopFails = true;
            byte[] second = {60, 2};
            d.reserve("10/a", second.length);
            st[1] = HostChecks.taken(d.run(new Decoder.Request(GuestLink.OP_THUMBNAIL, 8, 8, second, second.length,
                    second.length, "10/a", true, c.now() + 3000).forUser(10))).status;
        } finally {
            Decoder.sSentForTest = null;
        }
        boolean apart = true;
        synchronized (sent) {
            for (java.util.Set<Integer> users : sent.values()) apart &= users.size() == 1;
        }
        check("cleanup: a failed VM stop in a switch is tried again, users stay apart", !vm.stopFails
                && st[0] == GuestLink.OK && st[1] == GuestLink.OK && apart && d.switches() == 1,
                "statuses " + java.util.Arrays.toString(st) + ", users per start " + sent + ", switches "
                        + d.switches());
    }
}
