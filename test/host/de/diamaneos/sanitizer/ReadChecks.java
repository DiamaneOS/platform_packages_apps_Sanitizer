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
import java.util.concurrent.atomic.AtomicLong;

/**
 * Reads of caller files (Reads) with latches that put the reader and its waiting caller in a chosen order: what a
 * read made has exactly one taker (the caller, or the reader dropping it), the caller's descriptor is closed exactly
 * once, slots and stuck counts come back, on time-outs and interruptions on either side of publication. And the
 * slots: one lane's stalled reads take at most Reads.PER_LANE of them, another lane still reads.
 */
final class ReadChecks {
    private ReadChecks() {
    }

    // What a read made: charged to a fake budget until taken and given back, or dropped.
    static final class Made {
        final AtomicLong budget;
        boolean given;

        Made(AtomicLong budget) {
            this.budget = budget;
            budget.addAndGet(100);
        }

        synchronized void giveBack() {
            if (given) throw new IllegalStateException("given back twice");
            given = true;
            budget.addAndGet(-100);
        }
    }

    static final java.util.concurrent.ExecutorService READERS = java.util.concurrent.Executors.newCachedThreadPool(
            r -> {
                Thread t = new Thread(r, "check-read");
                t.setDaemon(true);
                return t;
            });

    // One read: what the caller got, how often the reader dropped and the descriptor was closed.
    static final class Outcome {
        volatile Made got;
        final AtomicInteger dropped = new AtomicInteger();
        final AtomicInteger closed = new AtomicInteger();
        volatile boolean returned;
        volatile long millis = -1; // how long the caller's thread was in the read
    }

    static Thread caller(Reads reads, String lane, Reads.Read<Made> read, Outcome o, long waitMillis) {
        return caller(reads, 1000, lane, read, o, waitMillis);
    }

    // A read of caller uid (its own binder thread here).
    static Thread caller(Reads reads, int uid, String lane, Reads.Read<Made> read, Outcome o, long waitMillis) {
        Thread t = new Thread(() -> {
            long t0 = System.nanoTime();
            o.got = reads.run(uid, lane, read, m -> {
                o.dropped.incrementAndGet();
                m.giveBack();
            }, o.closed::incrementAndGet, waitMillis);
            o.millis = (System.nanoTime() - t0) / 1000000;
            o.returned = true;
        });
        t.start();
        return t;
    }

    static boolean await(CountDownLatch l) {
        try {
            return l.await(10, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            return false;
        }
    }

    // Exactly one taker, closed once, budget back once the caller gave back what it got, slots and stuck back.
    static String settled(Reads reads, String lane, Outcome o, AtomicLong budget) throws InterruptedException {
        if (o.got != null) o.got.giveBack();
        // The reader closes the descriptor after it dropped what nobody took, then gives back its slot.
        boolean back = HostChecks.waitFor(() -> o.closed.get() >= 1 && reads.held(lane)[0] == 0
                && reads.held(lane)[2] == 0, 5000);
        int takers = (o.got != null ? 1 : 0) + o.dropped.get();
        boolean ok = back && takers == 1 && o.closed.get() == 1 && budget.get() == 0;
        return ok ? null : "takers " + takers + ", closed " + o.closed.get() + ", budget " + budget.get()
                + ", held " + java.util.Arrays.toString(reads.held(lane));
    }

    static void handoffChecks() throws Exception {
        // Published, and the reader is still on its way out when the caller's time runs out: the caller has it.
        Reads reads = new Reads(READERS);
        AtomicLong budget = new AtomicLong();
        Outcome o = new Outcome();
        CountDownLatch out = new CountDownLatch(1);
        Reads.sAfterPublishForTest = () -> await(out);
        try {
            AtomicLong b1 = budget;
            Thread t = caller(reads, "0/a", () -> new Made(b1), o, 300);
            t.join(5000);
            boolean callerGotIt = o.returned && o.got != null;
            out.countDown();
            String s = settled(reads, "0/a", o, budget);
            check("reads: published as the time runs out, the caller has it, nothing stuck", callerGotIt
                    && s == null, "caller got it " + callerGotIt + (s != null ? ", " + s : ""));
        } finally {
            Reads.sAfterPublishForTest = null;
            out.countDown();
        }

        // The time runs out before publication: the reader drops it once it ends, the stuck count goes back.
        reads = new Reads(READERS);
        budget = new AtomicLong();
        o = new Outcome();
        CountDownLatch slow = new CountDownLatch(1);
        AtomicLong b2 = budget;
        Thread t = caller(reads, "0/a", () -> {
            await(slow);
            return new Made(b2);
        }, o, 200);
        t.join(5000);
        int stuckWhile = reads.held("0/a")[2];
        slow.countDown();
        String s = settled(reads, "0/a", o, budget);
        check("reads: the time runs out before publication, the reader drops it", o.returned && o.got == null
                && stuckWhile == 1 && s == null, "stuck while it ran " + stuckWhile + (s != null ? ", " + s : ""));

        // The caller is interrupted before publication: the reader drops it, nothing counted as stuck.
        reads = new Reads(READERS);
        budget = new AtomicLong();
        o = new Outcome();
        CountDownLatch slow2 = new CountDownLatch(1);
        AtomicLong b3 = budget;
        t = caller(reads, "0/a", () -> {
            await(slow2);
            return new Made(b3);
        }, o, 10000);
        Thread.sleep(100);
        t.interrupt();
        t.join(5000);
        int stuckAfterInterrupt = reads.held("0/a")[2];
        slow2.countDown();
        s = settled(reads, "0/a", o, budget);
        check("reads: an interrupted caller before publication, the reader drops it", o.returned && o.got == null
                && stuckAfterInterrupt == 0 && s == null, "stuck " + stuckAfterInterrupt + (s != null ? ", " + s : ""));

        // Time-outs and interruptions right at publication, in random order: always exactly one taker.
        java.util.Random random = new java.util.Random(21);
        String broken = null;
        for (int i = 0; i < 300 && broken == null; i++) {
            Reads r = new Reads(READERS);
            AtomicLong b = new AtomicLong();
            Outcome x = new Outcome();
            int readMs = random.nextInt(6);
            int waitMs = 1 + random.nextInt(6);
            boolean interrupt = random.nextBoolean();
            Thread c = caller(r, "0/a", () -> {
                try {
                    Thread.sleep(readMs);
                } catch (InterruptedException e) {
                    // read on
                }
                return new Made(b);
            }, x, waitMs);
            if (interrupt) {
                Thread.sleep(random.nextInt(6));
                c.interrupt();
            }
            c.join(5000);
            broken = settled(r, "0/a", x, b);
            if (broken != null) broken = "round " + i + ": " + broken;
        }
        check("reads: time-outs and interruptions at publication, exactly one taker in 300 rounds", broken == null,
                broken == null ? "" : broken);
    }

    static void slotChecks() throws Exception {
        // Six stalled reads of one lane: at most PER_LANE run at once, the rest find no slot in their time. Another
        // lane still reads. Once two of the lane's reads are stuck it is refused at once. All comes back once the
        // stalled reads end.
        Reads reads = new Reads(READERS);
        AtomicLong budget = new AtomicLong();
        CountDownLatch stall = new CountDownLatch(1);
        AtomicInteger running = new AtomicInteger();
        AtomicInteger most = new AtomicInteger();
        Outcome[] os = new Outcome[6];
        Thread[] ts = new Thread[6];
        for (int i = 0; i < 6; i++) {
            os[i] = new Outcome();
            ts[i] = caller(reads, "0/stalled", () -> {
                most.accumulateAndGet(running.incrementAndGet(), Math::max);
                await(stall);
                running.decrementAndGet();
                return new Made(budget);
            }, os[i], 300);
        }
        for (Thread t : ts) t.join(5000);
        Outcome healthy = new Outcome();
        caller(reads, "0/healthy", () -> new Made(budget), healthy, 300).join(5000);
        boolean healthyRead = healthy.got != null;
        if (healthy.got != null) healthy.got.giveBack();
        long t0 = System.nanoTime();
        Outcome refused = new Outcome();
        caller(reads, "0/stalled", () -> new Made(budget), refused, 300).join(5000);
        long refusedMs = (System.nanoTime() - t0) / 1000000;
        int[] heldWhile = reads.held("0/stalled");
        stall.countDown();
        boolean back = HostChecks.waitFor(() -> reads.held("0/stalled")[0] == 0
                && reads.held("0/stalled")[2] == 0, 5000);
        int closed = refused.closed.get();
        for (Outcome o : os) closed += o.closed.get();
        check("reads: one lane's stalled reads take at most " + Reads.PER_LANE + " slots, another lane reads",
                most.get() <= Reads.PER_LANE && healthyRead && refused.got == null && refusedMs < 250 && back
                        && closed == 7 && budget.get() == 0, "at most " + most.get() + " at once, healthy lane read "
                        + healthyRead + ", refused in " + refusedMs + " ms, held while stalled "
                        + java.util.Arrays.toString(heldWhile) + ", all back " + back + ", closed " + closed
                        + " of 7, budget " + budget.get());
    }

    // Callers that read at once, each on its own thread, while other callers' reads stall: a lane or a caller past
    // its allowance is refused at once (no binder thread waits for a slot), and with every slot held by stalled
    // reads a caller with none still reads.
    static void callerChecks() throws Exception {
        CountDownLatch stall = new CountDownLatch(1);
        AtomicLong budget = new AtomicLong();
        Reads.Read<Made> stalled = () -> {
            await(stall);
            return new Made(budget);
        };
        Reads.Read<Made> quick = () -> new Made(budget);
        try {
            // A lane with PER_LANE reads waited on: another caller's read of that lane is refused at once.
            Reads reads = new Reads(READERS);
            for (int i = 0; i < Reads.PER_LANE; i++) caller(reads, 1000, "0/a", stalled, new Outcome(), 3000);
            HostChecks.waitFor(() -> reads.held("0/a")[1] == Reads.PER_LANE, 2000);
            Outcome over = new Outcome();
            caller(reads, 1001, "0/a", quick, over, 3000).join(5000);
            check("reads: a lane at its allowance is refused at once, no binder thread waits for a slot",
                    over.returned && over.got == null && over.millis < 100 && over.closed.get() == 1,
                    "got " + (over.got != null) + " in " + over.millis + " ms, closed " + over.closed.get());

            // One caller with WAITING_PER_CALLER reads waited on, each of another lane: its next read is refused.
            Reads byCaller = new Reads(READERS);
            for (int i = 0; i < 4; i++) caller(byCaller, 2000, "0/b" + i, stalled, new Outcome(), 3000);
            HostChecks.waitFor(() -> byCaller.held("0/b0")[0] == 4, 2000);
            Outcome fifth = new Outcome();
            caller(byCaller, 2000, "0/b4", quick, fifth, 3000).join(5000);
            if (fifth.got != null) fifth.got.giveBack();
            check("reads: a caller waiting on 4 reads is refused another at once, whatever its lane",
                    fifth.returned && fifth.got == null && fifth.millis < 100, "got " + (fifth.got != null) + " in "
                            + fifth.millis + " ms");

            // Ordinary slots held by stalled reads of seven callers, their waits over: a caller with no slot still reads
            // at once, a stalled caller gets no more.
            Reads full = new Reads(READERS);
            Thread[] ts = new Thread[Reads.ALL - Reads.FIRST_READS];
            for (int i = 0; i < ts.length; i++) {
                ts[i] = caller(full, 3000 + i / 4, "0/c" + i / 4, stalled, new Outcome(), 200);
            }
            for (Thread t : ts) t.join(5000);
            int[] heldFull = full.held("0/c0");
            Outcome healthy = new Outcome();
            caller(full, 4000, "10/healthy", quick, healthy, 3000).join(5000);
            boolean read = healthy.got != null;
            if (healthy.got != null) healthy.got.giveBack();
            Outcome again = new Outcome();
            caller(full, 3000, "0/c-new", quick, again, 3000).join(5000);
            if (again.got != null) again.got.giveBack();
            check("reads: with ordinary slots stalled a first caller uses the finite reserve, a stalled caller does not",
                    heldFull[0] == Reads.ALL - Reads.FIRST_READS && read && healthy.millis < 100 && again.got == null
                            && again.millis < 100, "held " + java.util.Arrays.toString(heldFull) + ", healthy read "
                            + read + " in " + healthy.millis + " ms, stalled caller got " + (again.got != null)
                            + " in " + again.millis + " ms");

            // One caller's stalled reads in many lanes take at most PER_CALLER slots.
            Reads many = new Reads(READERS);
            for (int round = 0; round < Reads.PER_CALLER / 4; round++) {
                Thread[] r = new Thread[4];
                for (int i = 0; i < 4; i++) r[i] = caller(many, 5000, "0/d" + (round * 4 + i), stalled, new Outcome(), 100);
                for (Thread t : r) t.join(5000);
            }
            int heldMany = many.held("0/d0")[0];
            Outcome more = new Outcome();
            caller(many, 5000, "0/d-new", quick, more, 3000).join(5000);
            if (more.got != null) more.got.giveBack();
            check("reads: one caller's stalled reads take at most " + Reads.PER_CALLER + " slots",
                    heldMany == Reads.PER_CALLER && more.got == null && more.millis < 100, "held " + heldMany
                            + ", another got " + (more.got != null) + " in " + more.millis + " ms");
        } finally {
            stall.countDown();
        }
    }

    // Setting a read up fails before any reader exists (out of memory): the caller's descriptor is closed all the same.
    static void setUpChecks() throws Exception {
        Reads reads = new Reads(READERS);
        Outcome o = new Outcome();
        Reads.sSetUpForTest = () -> {
            throw new OutOfMemoryError("read set-up (injected)");
        };
        boolean threw = false;
        try {
            reads.run(1000, "0/a", () -> new Made(new AtomicLong()), m -> { }, o.closed::incrementAndGet, 1000);
        } catch (OutOfMemoryError e) {
            threw = true;
        } finally {
            Reads.sSetUpForTest = null;
        }
        check("reads: a failed read set-up still closes the caller's descriptor, once", threw
                && o.closed.get() == 1 && reads.held("0/a")[0] == 0, "fault " + threw + ", closed " + o.closed.get()
                + ", held " + java.util.Arrays.toString(reads.held("0/a")));
    }

    static void run() throws Exception {
        handoffChecks();
        slotChecks();
        callerChecks();
        setUpChecks();
    }
}
