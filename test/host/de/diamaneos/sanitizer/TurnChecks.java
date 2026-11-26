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
                    Decoder.Request r = HostChecks.taken(d.run(new Decoder.Request(GuestLink.OP_THUMBNAIL, 8, 8,
                            file, file.length, file.length, lane, true, HostChecks.FAR).forUser(user)));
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
                Decoder.Request r = HostChecks.taken(d.run(new Decoder.Request(GuestLink.OP_THUMBNAIL, 8, 8, file,
                        file.length, file.length, "10/scan", false, HostChecks.FAR).forUser(10)));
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
        ninth();
        handOff();
    }

    // Requests queued in both of a decoder's queues (its lanes).
    static int queued(Decoder d) throws Exception {
        int n = 0;
        for (String f : new String[] {"mScheduler", "mSmall"}) {
            java.lang.reflect.Field q = Decoder.class.getDeclaredField(f);
            q.setAccessible(true);
            n += ((Scheduler) q.get(d)).size();
        }
        return n;
    }

    // A request on its own thread under a name (its sends are recorded by it), queued before the next one starts.
    static void queue(Decoder d, java.util.List<Thread> threads, int op, int size, int user, boolean shared,
            boolean urgent, String lane, java.util.Map<Decoder.Request, Integer> names, int name) throws Exception {
        byte[] file = new byte[size];
        file[0] = (byte) threads.size();
        file[size - 1] = (byte) user;
        if (!d.reserve(lane, file.length)) throw new IllegalStateException("no budget for the test input");
        int box = op == GuestLink.OP_THUMBNAIL ? 8 : 0;
        Decoder.Request q = new Decoder.Request(op, box, box, file, file.length, file.length, lane, urgent,
                HostChecks.FAR).forUser(user);
        Decoder.Request r = shared ? q.sharedImage() : q;
        names.put(r, name);
        int before = queued(d);
        Thread t = new Thread(() -> HostChecks.taken(d.run(r)));
        t.start();
        threads.add(t);
        HostChecks.waitFor(() -> {
            try {
                return queued(d) > before;
            } catch (Exception e) {
                return true;
            }
        }, 2000);
    }

    // A turn is at most Decoder.TURN_REQUESTS requests, the one it is for included: eight older shared images of the
    // run's own user before the first foreign shared image whose hold ended make no turn of nine.
    static void ninth() throws Exception {
        AtomicLong clock = new AtomicLong(1000);
        Decoder.sLimits = HostChecks.NO_IDLE_RESTARTS;
        java.util.List<int[]> sent = java.util.Collections.synchronizedList(new java.util.ArrayList<>());
        java.util.List<Thread> threads = new java.util.ArrayList<>();
        try {
            HostChecks.FakeVm vm = new HostChecks.FakeVm();
            vm.countStarts = true;
            HostChecks.HeldChannel hold = new HostChecks.HeldChannel(HostChecks.thumbOk(8, 8));
            vm.script.add(hold);
            vm.always = HostChecks.thumbOk(8, 8);
            Decoder d = new Decoder(vm, clock::get);
            java.util.Map<Decoder.Request, Integer> names = new java.util.concurrent.ConcurrentHashMap<>();
            Decoder.sAllSentForTest = (generation, r) -> {
                Integer name = names.get(r);
                if (name != null) sent.add(new int[] {generation, name});
            };
            queue(d, threads, GuestLink.OP_THUMBNAIL, 4, 0, false, true, "0/files", names, 0);
            HostChecks.waitFor(() -> sent.size() == 1, 2000); // in the VM, held there
            for (int i = 1; i <= 8; i++) {
                queue(d, threads, GuestLink.OP_THUMBNAIL, 4, 0, true, true, "0/sysui" + i, names, i);
            }
            queue(d, threads, GuestLink.OP_THUMBNAIL, 4, 10, true, true, "10/sysui", names, 9);
            queue(d, threads, GuestLink.OP_THUMBNAIL, 4, 0, false, true, "0/files", names, 10);
            clock.addAndGet(Decoder.HOLD_LIMIT_MILLIS + 1);
            hold.release.countDown();
            for (Thread t : threads) t.join(10000);
        } finally {
            Decoder.sAllSentForTest = null;
            Decoder.sLimits = Decoder.DEFAULT_LIMITS;
        }
        int turnStart = -1;
        int inTurnStart = 0;
        synchronized (sent) {
            for (int[] x : sent) if (x[1] == 9) turnStart = x[0];
            for (int[] x : sent) if (x[0] == turnStart) inTurnStart++;
        }
        StringBuilder order = new StringBuilder();
        synchronized (sent) {
            for (int[] x : sent) order.append(' ').append(x[0]).append(':').append(x[1]);
        }
        check("turns: a turn is at most " + Decoder.TURN_REQUESTS + " requests, the one it is for included",
                turnStart > 0 && inTurnStart == Decoder.TURN_REQUESTS, "sent in the turn's VM start " + inTurnStart
                        + ", sends (start:request)" + order);
    }

    // A turn's request that the small lane sends on to the big lane keeps its turn while both lanes work: no other
    // switch comes between its small-lane try and its big-lane decode.
    static void handOff() throws Exception {
        AtomicLong clock = new AtomicLong(1000);
        Decoder.sLimits = HostChecks.NO_IDLE_RESTARTS;
        java.util.List<int[]> sent = java.util.Collections.synchronizedList(new java.util.ArrayList<>());
        java.util.List<Thread> threads = new java.util.ArrayList<>();
        HostChecks.HeldChannel small = new HostChecks.HeldChannel(HostChecks.failure(GuestLink.BIG_LANE));
        try {
            HostChecks.FakeVm vm = new HostChecks.FakeVm();
            vm.countStarts = true;
            vm.lanes = true;
            HostChecks.HeldChannel hold = new HostChecks.HeldChannel(HostChecks.thumbOk(8, 8));
            vm.script.add(hold);
            vm.always = HostChecks.thumbOk(8, 8);
            vm.smallScript.add(small);
            vm.smallAlways = HostChecks.thumbOk(8, 8);
            Decoder d = new Decoder(vm, clock::get);
            java.util.Map<Decoder.Request, Integer> names = new java.util.concurrent.ConcurrentHashMap<>();
            Decoder.sAllSentForTest = (generation, r) -> {
                Integer name = names.get(r);
                if (name != null) sent.add(new int[] {generation, name});
            };
            int large = GuestLink.SMALL_INPUT_BYTES + 1;
            queue(d, threads, GuestLink.OP_THUMBNAIL, large, 0, false, true, "0/files", names, 0);
            HostChecks.waitFor(() -> sent.size() == 1, 2000); // on the big lane, held there
            queue(d, threads, GuestLink.OP_THUMBNAIL, 4, 10, true, true, "10/sysui", names, 1);
            queue(d, threads, GuestLink.OP_THUMBNAIL, large, 0, false, true, "0/files", names, 2);
            clock.addAndGet(Decoder.HOLD_LIMIT_MILLIS + 1);
            Thread.sleep(500); // a lane thread decides the turn: it waits for the request in the VM
            hold.release.countDown();
            HostChecks.waitFor(() -> sent.size() >= 2, 3000); // the shared image on the small lane, held there
            Thread.sleep(1000); // both lane threads look at the queues meanwhile
            small.release.countDown();
            for (Thread t : threads) t.join(10000);
        } finally {
            small.release.countDown();
            Decoder.sAllSentForTest = null;
            Decoder.sLimits = Decoder.DEFAULT_LIMITS;
        }
        java.util.List<Integer> starts = new java.util.ArrayList<>();
        StringBuilder order = new StringBuilder();
        synchronized (sent) {
            for (int[] x : sent) {
                if (x[1] == 1) starts.add(x[0]);
                order.append(' ').append(x[0]).append(':').append(x[1]);
            }
        }
        check("turns: a turn's request sent on to the big lane keeps its turn while both lanes work",
                starts.size() == 2 && starts.get(0).equals(starts.get(1)), "the shared image's VM starts " + starts
                        + ", sends (start:request)" + order);
    }
}
