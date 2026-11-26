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
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * The user rule over both lanes: a VM start that took per-user content of a user sends nothing of another user and
 * answers nobody else, shared images included, for its whole life. Every request sent is recorded where it meets the
 * VM (Decoder.sAllSentForTest), every answer with the VM start it came from, and the owners each VM start answered
 * are checked against the per-user content it took.
 */
final class IsolationChecks {
    private IsolationChecks() {
    }

    /** A reply after a few real milliseconds, a fresh channel for every connection: requests overlap on the lanes. */
    static final class SlowChannel implements GuestLink.Channel {
        private final HostChecks.FakeChannel mReply;
        private final long mMillis;
        private boolean mWaited;

        SlowChannel(byte[] reply, long millis) {
            mReply = new HostChecks.FakeChannel(reply);
            mMillis = millis;
        }

        @Override
        public int read(byte[] b, int off, int len, long deadline) throws java.io.IOException {
            if (!mWaited) {
                mWaited = true;
                try {
                    Thread.sleep(mMillis);
                } catch (InterruptedException e) {
                    throw new java.io.InterruptedIOException();
                }
            }
            return mReply.read(b, off, len, deadline);
        }

        @Override public void write(byte[] b, int off, int len, long deadline) {}

        @Override public void close() {}
    }

    // Per VM start (decoder, start): the users of its per-user content, every owner sent to it, every owner answered.
    static final class Start {
        final Set<Integer> perUser = new TreeSet<>();
        final Set<Integer> sent = new TreeSet<>();
        final Set<Integer> answered = new TreeSet<>();

        @Override
        public String toString() {
            return "per-user " + perUser + ", sent " + sent + ", answered " + answered;
        }
    }

    static final Map<Long, Start> STARTS = new TreeMap<>();
    static volatile int sDecoder;

    static synchronized Start start(int generation) {
        return STARTS.computeIfAbsent(((long) sDecoder << 32) | generation, k -> new Start());
    }

    /** The first VM start that took per-user content of a user and sent or answered another owner, else null. */
    static synchronized String broken() {
        for (Map.Entry<Long, Start> e : STARTS.entrySet()) {
            Start s = e.getValue();
            if (s.perUser.isEmpty()) continue;
            Set<Integer> owners = new TreeSet<>(s.sent);
            owners.addAll(s.answered);
            if (s.perUser.size() > 1 || !s.perUser.containsAll(owners)) {
                return "decoder " + (e.getKey() >> 32) + " VM start " + (e.getKey() & 0xffffffffL) + ": " + s;
            }
        }
        return null;
    }

    // Owners answered by VM starts that took per-user content, per user of that content: the record the checks print.
    static synchronized Map<Integer, Set<Integer>> answeredAfterPerUser() {
        Map<Integer, Set<Integer>> m = new TreeMap<>();
        for (Start s : STARTS.values()) {
            for (int u : s.perUser) m.computeIfAbsent(u, k -> new TreeSet<>()).addAll(s.answered);
        }
        return m;
    }

    static Decoder decoder(HostChecks.FakeVm vm, Scheduler.Clock c) {
        synchronized (IsolationChecks.class) {
            sDecoder++;
        }
        return new Decoder(vm, c);
    }

    /** A request on its own thread: its answer's VM start is recorded once it returns with an answer. */
    static Thread request(Decoder d, byte[] file, int user, boolean shared, boolean urgent, String lane, int[] status,
            int at) {
        Thread t = new Thread(() -> {
            if (!d.reserve(lane, file.length)) {
                status[at] = -99;
                return;
            }
            Decoder.Request q = new Decoder.Request(GuestLink.OP_THUMBNAIL, 8, 8, file, file.length, file.length,
                    lane, urgent, HostChecks.FAR).forUser(user);
            Decoder.Request r = HostChecks.taken(d.run(shared ? q.sharedImage() : q));
            status[at] = r.status;
            if (r.answer != null && r.sentTo() >= 0) {
                synchronized (IsolationChecks.class) {
                    start(r.sentTo()).answered.add(user);
                }
            }
        });
        t.start();
        return t;
    }

    static void run() throws Exception {
        java.util.concurrent.atomic.AtomicLong clock = new java.util.concurrent.atomic.AtomicLong(1000);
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
        Decoder.sAllSentForTest = (generation, r) -> {
            if (r.user == Decoder.ANY_USER) return; // a ping
            synchronized (IsolationChecks.class) {
                Start s = start(generation);
                s.sent.add(r.user);
                if (!r.shared) s.perUser.add(r.user);
            }
        };
        Decoder.sLimits = HostChecks.NO_IDLE_RESTARTS;
        byte[] big = new byte[GuestLink.SMALL_INPUT_BYTES + 100];
        try {
            // The overlap the hold allowed: user 0's large decode is on the big lane when user 10's shared image ends
            // its hold. It may not go to the small lane of that VM start: it waits for the decode, then a fresh one.
            HostChecks.FakeVm vm = new HostChecks.FakeVm();
            vm.countStarts = true;
            vm.lanes = true;
            HostChecks.HeldChannel hold = new HostChecks.HeldChannel(HostChecks.thumbOk(8, 8));
            vm.script.add(hold);
            vm.always = HostChecks.thumbOk(8, 8);
            vm.smallAlways = HostChecks.thumbOk(8, 8);
            Decoder d = decoder(vm, c);
            int[] st = HostChecks.unset(2);
            Thread p = request(d, big, 0, false, false, "0/mp", st, 0);
            Thread.sleep(50);
            Thread s = request(d, new byte[] {1}, 10, true, true, "10/sysui", st, 1);
            long t0 = clock.get();
            HostChecks.waitFor(() -> clock.get() - t0 > Decoder.HOLD_LIMIT_MILLIS + 1000, 5000); // past the hold
            boolean waited = st[1] == Integer.MIN_VALUE;
            hold.release.countDown();
            p.join(30000);
            s.join(30000);
            String b1 = broken();
            check("isolation: a shared image never goes beside another user's per-user decode on the other lane",
                    b1 == null && waited && HostChecks.allOk(st), "waited for the decode " + waited + ", statuses "
                            + java.util.Arrays.toString(st) + (b1 != null ? ", " + b1 : ""));

            // Both lanes, two users, per-user content and shared images, waiting and background, overlapping: no VM
            // start that took per-user content of a user is sent or answers anything of another user.
            vm = new HostChecks.FakeVm();
            vm.countStarts = true;
            vm.lanes = true;
            vm.alwaysMade = () -> new SlowChannel(HostChecks.thumbOk(8, 8), 15);
            vm.smallAlwaysMade = () -> new SlowChannel(HostChecks.thumbOk(8, 8), 5);
            d = decoder(vm, c);
            java.util.Random random = new java.util.Random(1121);
            int n = 80;
            st = HostChecks.unset(n);
            List<Thread> threads = new ArrayList<>();
            for (int i = 0; i < n; i++) {
                int user = random.nextBoolean() ? 0 : 10;
                boolean shared = random.nextInt(3) == 0;
                boolean urgent = random.nextInt(4) != 0;
                byte[] file = random.nextInt(4) == 0 ? new byte[GuestLink.SMALL_INPUT_BYTES + 1 + i]
                        : new byte[] {(byte) i, 2};
                threads.add(request(d, file, user, shared, urgent, user + (shared ? "/sysui" : "/mp" + (i % 2)), st,
                        i));
                Thread.sleep(random.nextInt(30));
            }
            for (Thread t : threads) t.join(60000);
            String b2 = broken();
            check("isolation: both lanes, two users, a VM start with per-user content answers only its user",
                    b2 == null && HostChecks.allOk(st) && HostChecks.idleHeld(d) == 0, (b2 != null ? b2 + ", " : "")
                            + "owners answered per user of per-user content " + answeredAfterPerUser()
                            + ", switches " + d.switches() + ", statuses ok " + HostChecks.allOk(st));
        } finally {
            ticker.interrupt();
            Decoder.sAllSentForTest = null;
            Decoder.sLimits = Decoder.DEFAULT_LIMITS;
        }
    }
}
