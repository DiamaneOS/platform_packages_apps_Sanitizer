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
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/** Admission setup and saturated first readers use the production accounting. */
final class AdmissionChecks {
    static void run() throws Exception {
        fault();
        submissionCleanup();
        completedHandoff();
        saturation();
    }

    static void fault() throws Exception {
        for (boolean existing : new boolean[] {false, true}) {
            Reads reads = new Reads(ReadChecks.READERS);
            CountDownLatch stall = new CountDownLatch(1);
            AtomicLong budget = new AtomicLong();
            AtomicInteger closed = new AtomicInteger();
            List<Thread> callers = new ArrayList<>();
            try {
                if (existing) {
                    callers.add(ReadChecks.caller(reads, 7000, "kept", () -> {
                        ReadChecks.await(stall);
                        return new ReadChecks.Made(budget);
                    }, new ReadChecks.Outcome(), 100));
                    callers.get(0).join(1000);
                }
                int baseline = reads.held("kept")[0];
                int faults = 0;
                Reads.sLaneForTest = () -> { throw new OutOfMemoryError("lane insertion (injected)"); };
                for (int i = 0; i < 4; i++) {
                    try {
                        reads.run(7000, "fault" + i, () -> new ReadChecks.Made(budget),
                                ReadChecks.Made::giveBack, closed::incrementAndGet, 100);
                    } catch (OutOfMemoryError e) {
                        faults++;
                    }
                }
                Reads.sLaneForTest = null;
                int afterFault = reads.held("kept")[0];
                int available = 4;
                CountDownLatch entered = new CountDownLatch(available);
                for (int i = 0; i < available; i++) {
                    callers.add(ReadChecks.caller(reads, 7000, "good" + i, () -> {
                        entered.countDown();
                        ReadChecks.await(stall);
                        return new ReadChecks.Made(budget);
                    }, new ReadChecks.Outcome(), 100));
                }
                boolean full = entered.await(1, java.util.concurrent.TimeUnit.SECONDS);
                for (Thread t : callers) t.join(1000);
                check("admission: lane insertion faults restore the full user allowance, existing " + existing,
                        faults == 4 && closed.get() == 4 && afterFault == baseline && full
                        && reads.held("kept")[0] == baseline + available,
                        "faults " + faults + ", closed " + closed + ", before " + baseline + ", after fault "
                        + afterFault + ", full allowance " + full + ", slots " + reads.held("kept")[0]);
            } finally {
                Reads.sLaneForTest = null;
                stall.countDown();
                for (Thread t : callers) t.join(1000);
            }
            check("admission: setup fault accounting returns to zero, existing " + existing,
                    HostChecks.waitFor(() -> reads.held("kept")[0] == 0 && budget.get() == 0, 2000),
                    "slots " + reads.held("kept")[0] + ", budget " + budget);
        }
    }

    static void submissionCleanup() throws Exception {
        java.util.concurrent.atomic.AtomicBoolean refuse = new java.util.concurrent.atomic.AtomicBoolean(true);
        Reads reads = new Reads(task -> {
            if (refuse.get()) throw new java.util.concurrent.RejectedExecutionException("injected submission failure");
            ReadChecks.READERS.execute(task);
        });
        AtomicInteger closed = new AtomicInteger();
        AtomicLong budget = new AtomicLong();
        CountDownLatch stall = new CountDownLatch(1);
        List<Thread> callers = new ArrayList<>();
        int faults = 0;
        AtomicInteger cleanupFaults = new AtomicInteger();
        try {
            Reads.sCleanupForTest = () -> {
                cleanupFaults.incrementAndGet();
                throw new OutOfMemoryError("accounting entry cleanup (injected)");
            };
            for (int i = 0; i < 4; i++) {
                try {
                    reads.run(7001, "rejected" + i, () -> new ReadChecks.Made(budget),
                            ReadChecks.Made::giveBack, closed::incrementAndGet, 100);
                } catch (OutOfMemoryError | java.util.concurrent.RejectedExecutionException e) {
                    faults++;
                }
            }
            Reads.sCleanupForTest = null;
            int after = reads.held("rejected0")[0];
            refuse.set(false);
            CountDownLatch entered = new CountDownLatch(4);
            for (int i = 0; i < 4; i++) callers.add(ReadChecks.caller(reads, 7001, "recovered" + i, () -> {
                entered.countDown();
                ReadChecks.await(stall);
                return new ReadChecks.Made(budget);
            }, new ReadChecks.Outcome(), 100));
            boolean full = entered.await(1, java.util.concurrent.TimeUnit.SECONDS);
            for (Thread t : callers) t.join(1000);
            check("admission: failed submission and cleanup return both the slot and waiter allowance",
                    faults == 4 && cleanupFaults.get() == 4 && closed.get() == 4 && after == 0 && full && reads.held("rejected0")[0] == 4,
                    "faults " + faults + ", closed " + closed + ", slots after failure " + after
                    + ", full allowance " + full + ", held " + reads.held("rejected0")[0]);
        } finally {
            Reads.sCleanupForTest = null;
            stall.countDown();
            for (Thread t : callers) t.join(1000);
        }
        check("admission: recovered submissions return every slot and result",
                HostChecks.waitFor(() -> reads.held("rejected0")[0] == 0 && budget.get() == 0, 2000),
                "slots " + reads.held("rejected0")[0] + ", budget " + budget);
    }

    static void completedHandoff() throws Exception {
        // A reader may finish before execute returns and before its caller checks publication.
        Reads reads = new Reads(Runnable::run);
        AtomicLong budget = new AtomicLong();
        AtomicInteger closed = new AtomicInteger();
        java.util.concurrent.atomic.AtomicReference<ReadChecks.Made> produced = new java.util.concurrent.atomic.AtomicReference<>();
        ReadChecks.Made got = null;
        boolean threw = false;
        Reads.sWaitedForTest = () -> { throw new OutOfMemoryError("final waiter cleanup (injected)"); };
        try {
            got = reads.run(7002, "completed", () -> {
                ReadChecks.Made made = new ReadChecks.Made(budget);
                produced.set(made);
                return made;
            }, ReadChecks.Made::giveBack, closed::incrementAndGet, 1000);
        } catch (OutOfMemoryError e) {
            threw = true;
        } finally {
            Reads.sWaitedForTest = null;
        }
        check("admission: optional waiter cleanup never loses a published result",
                !threw && got == produced.get() && got != null && budget.get() == 100 && closed.get() == 1
                && reads.held("completed")[0] == 0,
                "threw " + threw + ", received " + (got != null) + ", charged result " + budget
                + ", closed " + closed + ", slots " + reads.held("completed")[0]);
        // Test cleanup also frees the otherwise stranded control result on the failing implementation.
        if (produced.get() != null) produced.get().giveBack();
    }

    static void saturation() throws Exception {
        Reads reads = new Reads(ReadChecks.READERS);
        CountDownLatch stall = new CountDownLatch(1);
        AtomicLong budget = new AtomicLong();
        List<Thread> callers = new ArrayList<>();
        Reads.Read<ReadChecks.Made> blocked = () -> {
            ReadChecks.await(stall);
            return new ReadChecks.Made(budget);
        };
        int most = 0;
        try {
            // Fill ordinary capacity, then hold the finite reserve with successive first readers.
            for (int i = 0; i < 28; i++) callers.add(ReadChecks.caller(reads, 8000 + i / 4,
                    "regular" + i / 4, blocked, new ReadChecks.Outcome(), 100));
            for (Thread t : callers) t.join(1000);
            for (int i = 0; i < 12; i++) {
                Thread t = ReadChecks.caller(reads, 9000 + i, "first" + i, blocked, new ReadChecks.Outcome(), 100);
                callers.add(t);
                t.join(1000);
                most = Math.max(most, reads.held("first0")[0]);
            }
            ReadChecks.Outcome refused = new ReadChecks.Outcome();
            ReadChecks.caller(reads, 10000, "last", blocked, refused, 1000).join(2000);
            check("admission: stalled first readers across many users never exceed 32 slots",
                    most == Reads.ALL && refused.returned && refused.got == null && refused.millis < 100
                    && reads.held("last")[0] == Reads.ALL,
                    "maximum " + most + ", held " + reads.held("last")[0] + ", refused in " + refused.millis);
        } finally {
            stall.countDown();
            for (Thread t : callers) t.join(1000);
        }
        check("admission: saturated first readers return every slot and result",
                HostChecks.waitFor(() -> reads.held("first0")[0] == 0 && budget.get() == 0, 2000),
                "slots " + reads.held("first0")[0] + ", budget " + budget);
    }
}
