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

import java.util.ArrayList;
import java.util.List;
import java.util.function.Predicate;

/**
 * The VM works on one file at a time. Requests queue in lanes, one lane per package that supplied the bytes, so a
 * flood from one app only lengthens its own lane. Lanes take turns. Requests a user waits on (an open file, thumbnails
 * on screen) go before background requests, but after WAITING_BURST of them in a row one background request goes.
 * Each lane and the whole queue have caps: a full queue answers at once with "unavailable", which callers treat as
 * fail closed and ask again later.
 *
 * <p>Every job names the Android user whose image it is. The decoder takes only the jobs the VM may run now
 * ({@link #poll}): the VM holds per-user content of one user at a time (Decoder).
 *
 * <p>Thread-safe. Jobs are taken by one worker thread with {@link #take} or {@link #poll}.
 */
final class Scheduler {
    // Host checks only: a fault while removing an unused lane entry after dequeue.
    static volatile Runnable sCleanupForTest;
    static volatile java.util.function.Consumer<Job> sFinishedForTest;
    static volatile java.util.function.BiConsumer<Job, Scheduler> sAcceptedForTest;
    static volatile java.util.function.Consumer<Job> sClaimedForTest;
    // Host checks only: a fault before each fallible admission step.
    static volatile java.util.function.IntConsumer sAdmissionForTest;
    private static void admission(int point) {
        java.util.function.IntConsumer fault = sAdmissionForTest;
        if (fault != null) fault.accept(point);
    }

    static final int MAX_PER_LANE = 32;
    static final int MAX_TOTAL = 256;
    /** A job that holds no user's image (a ping, the service's own test images): it may run in any user's VM. */
    static final int ANY_USER = -1;

    /** A unit of work. The worker sets the result and the waiter collects it. */
    abstract static class Job {
        final String lane;
        final boolean userWaiting;
        final long deadline;
        /** The Android user whose image this is, or ANY_USER. */
        int user = ANY_USER;
        /** Shared, not per-user content: Android decodes it for every user in one process (Decoder). */
        boolean shared;
        /** The order in which jobs came, over every queue of a decoder: requests the user waits on go in this order. */
        long seq;
        /** When it was queued. */
        long queuedAt;
        private boolean mDone;
        private boolean mAbandoned; // its waiter gave up before it was done: nobody takes its result

        Job(String lane, boolean userWaiting, long deadline) {
            this.lane = lane == null ? "" : lane;
            this.userWaiting = userWaiting;
            this.deadline = deadline;
        }

        /** Runs on the worker thread. */
        abstract void run();

        /**
         * Marks the job done. True when its waiter takes its result, false when the waiter gave up before (then the
         * worker gives back what the result holds). Decided under the job's lock, with await and abandon.
         */
        synchronized boolean finish() {
            mDone = true;
            notifyAll();
            java.util.function.Consumer<Job> observer = sFinishedForTest;
            if (observer != null) try { observer.accept(this); } catch (Throwable ignored) {}
            return !mAbandoned;
        }

        /** Waits until the job ran or the deadline passed. Returns true when it ran: its result is the waiter's. */
        synchronized boolean await(Clock clock) throws InterruptedException {
            while (!mDone) {
                long left = deadline - clock.now();
                if (left <= 0) {
                    mAbandoned = true;
                    return false;
                }
                wait(left);
            }
            return true;
        }

        synchronized boolean abandoned() {
            return mAbandoned;
        }

        /** The waiter gives up (interrupted). False when the job was done already: its result is the waiter's. */
        synchronized boolean abandon() {
            if (mDone) return false;
            mAbandoned = true;
            return true;
        }
    }

    interface Clock {
        long now();
    }

    // Bounded slots are allocated before any caller can submit charged input. Admission, removal and rotation
    // thereafter change only references and primitives under this monitor. No metadata outlives the jobs it holds.
    private final Job[] mJobs = new Job[MAX_TOTAL];
    private final long[] mTickets = new long[MAX_TOTAL];
    private final long[] mTurns = new long[MAX_TOTAL];
    private long mArrival, mRotation;
    private int mTotal;
    static final int WAITING_BURST = 4;
    private int mWaitingInRow;

    Scheduler() {}

    /** True transfers the job to this queue. Every throwing or false return leaves it with the submitter. */
    synchronized boolean offer(Job job) {
        LifecycleFaults.at("queue-admit");
        admission(0);
        if (mTotal >= MAX_TOTAL) return false;
        int lane = 0;
        int free = -1;
        long turn = -1;
        for (int i = 0; i < MAX_TOTAL; i++) {
            Job old = mJobs[i];
            if (old == null) { free = i; continue; }
            if (old == job) return false;
            if (old.lane.equals(job.lane)) {
                lane++;
                if (old.userWaiting == job.userWaiting) turn = mTurns[i];
            }
        }
        if (lane >= MAX_PER_LANE) return false;
        // Commit starts here. All storage already exists and the monitor excludes every observer.
        mTickets[free] = ++mArrival;
        mTurns[free] = turn >= 0 ? turn : ++mRotation;
        mJobs[free] = job;
        mTotal++;
        java.util.function.BiConsumer<Job, Scheduler> observer = sAcceptedForTest;
        if (observer != null) try { observer.accept(job, this); } catch (Throwable ignored) {}
        notifyAll();
        return true;
    }

    synchronized Job take() throws InterruptedException {
        for (;;) {
            Job job = poll(j -> true);
            if (job != null) return job;
            wait();
        }
    }

    synchronized Job poll(Predicate<Job> allowed) { return poll(allowed, null); }

    /** The production claim is a field assignment before allocation-free queue removal. */
    synchronized Job poll(Predicate<Job> allowed, java.util.function.Consumer<Job> claim) {
        Job job = null;
        if (mWaitingInRow >= WAITING_BURST) job = next(false, allowed, claim);
        if (job == null) job = next(true, allowed, claim);
        if (job == null) job = next(false, allowed, claim);
        if (job != null) mWaitingInRow = job.userWaiting ? Math.min(mWaitingInRow + 1, WAITING_BURST) : 0;
        return job;
    }

    synchronized Job pollExpired(long now) { return pollExpired(now, null); }

    synchronized Job pollExpired(long now, java.util.function.Consumer<Job> claim) {
        Predicate<Job> expired = j -> j.deadline <= now || j.abandoned();
        Job job = next(true, expired, claim);
        return job != null ? job : next(false, expired, claim);
    }

    /** An observational snapshot. Allocation failure leaves the live queue unchanged. */
    synchronized List<Job> queued() {
        LifecycleFaults.at("queue-snapshot");
        List<Job> all = new ArrayList<>(mTotal);
        for (Job job : mJobs) if (job != null) all.add(job);
        return all;
    }

    synchronized int size() { return mTotal; }

    private Job next(boolean waiting, Predicate<Job> allowed, java.util.function.Consumer<Job> claim) {
        int best = -1;
        for (int i = 0; i < MAX_TOTAL; i++) {
            Job job = mJobs[i];
            if (job == null || job.userWaiting != waiting || !allowed.test(job)) continue;
            if (best < 0 || mTurns[i] < mTurns[best]
                    || mTurns[i] == mTurns[best] && mTickets[i] < mTickets[best]) best = i;
        }
        if (best < 0) return null;
        Job job = mJobs[best];
        if (claim != null) claim.accept(job);
        mJobs[best] = null;
        mTotal--;
        java.util.function.Consumer<Job> observer = sClaimedForTest;
        if (observer != null) try { observer.accept(job); } catch (Throwable ignored) {}
        long turn = ++mRotation;
        for (int i = 0; i < MAX_TOTAL; i++) {
            Job other = mJobs[i];
            if (other != null && other.userWaiting == waiting && other.lane.equals(job.lane)) mTurns[i] = turn;
        }
        Runnable fault = sCleanupForTest;
        if (fault != null) fault.run();
        return job;
    }
}
