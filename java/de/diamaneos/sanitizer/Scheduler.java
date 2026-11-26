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

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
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

        Job(String lane, boolean userWaiting, long deadline) {
            this.lane = lane == null ? "" : lane;
            this.userWaiting = userWaiting;
            this.deadline = deadline;
        }

        /** Runs on the worker thread. */
        abstract void run();

        synchronized void finish() {
            mDone = true;
            notifyAll();
        }

        /** Waits until the job ran or the deadline passed. Returns true when it ran. */
        synchronized boolean await(Clock clock) throws InterruptedException {
            while (!mDone) {
                long left = deadline - clock.now();
                if (left <= 0) return false;
                wait(left);
            }
            return true;
        }
    }

    interface Clock {
        long now();
    }

    // Insertion-ordered so turns rotate: a served lane moves to the end.
    private final LinkedHashMap<String, ArrayDeque<Job>> mWaiting = new LinkedHashMap<>();
    private final LinkedHashMap<String, ArrayDeque<Job>> mBackground = new LinkedHashMap<>();
    private final Map<String, Integer> mPerLane = new HashMap<>();
    private int mTotal;
    // Waiting jobs served in a row while background jobs wait. After WAITING_BURST of them one background job goes
    // first, so background work (scan sizes, special formats) is never starved by a steady stream of waiting ones.
    static final int WAITING_BURST = 4;
    private int mWaitingInRow;

    Scheduler() {
    }

    /** Queues the job. False when its lane or the whole queue is full. */
    synchronized boolean offer(Job job) {
        int lane = mPerLane.getOrDefault(job.lane, 0);
        if (lane >= MAX_PER_LANE || mTotal >= MAX_TOTAL) return false;
        (job.userWaiting ? mWaiting : mBackground).computeIfAbsent(job.lane, k -> new ArrayDeque<>()).add(job);
        mPerLane.put(job.lane, lane + 1);
        mTotal++;
        notifyAll();
        return true;
    }

    /**
     * The next job, waiting for one. A job whose deadline passed is returned too: the worker completes it as
     * unavailable and releases what it holds, so nothing leaves the queue without an answer.
     */
    synchronized Job take() throws InterruptedException {
        for (;;) {
            Job job = poll(j -> true);
            if (job != null) return job;
            wait();
        }
    }

    /**
     * The next job that {@code allowed} lets through, without waiting, in the order take() would hand jobs out (a
     * job the filter holds back keeps its place). Null when there is none.
     */
    synchronized Job poll(Predicate<Job> allowed) {
        Job job = null;
        if (mWaitingInRow >= WAITING_BURST) job = next(mBackground, allowed);
        if (job == null) job = next(mWaiting, allowed);
        if (job == null) job = next(mBackground, allowed);
        if (job != null) mWaitingInRow = job.userWaiting ? mWaitingInRow + 1 : 0;
        return job;
    }

    /** A job whose deadline passed, of any user, without waiting: it is answered "unavailable" and never runs. */
    synchronized Job pollExpired(long now) {
        Job job = next(mWaiting, j -> j.deadline <= now);
        return job != null ? job : next(mBackground, j -> j.deadline <= now);
    }

    /** A copy of every queued job, for the decoder's choice of the VM's user. */
    synchronized List<Job> queued() {
        List<Job> all = new ArrayList<>(mTotal);
        for (ArrayDeque<Job> q : mWaiting.values()) all.addAll(q);
        for (ArrayDeque<Job> q : mBackground.values()) all.addAll(q);
        return all;
    }

    synchronized int size() {
        return mTotal;
    }

    // The first job the filter allows, from the first lane that has one. That lane goes to the back.
    private Job next(LinkedHashMap<String, ArrayDeque<Job>> lanes, Predicate<Job> allowed) {
        String key = null;
        ArrayDeque<Job> q = null;
        Job job = null;
        for (Map.Entry<String, ArrayDeque<Job>> e : lanes.entrySet()) {
            for (Iterator<Job> jt = e.getValue().iterator(); jt.hasNext(); ) {
                Job j = jt.next();
                if (allowed.test(j)) {
                    jt.remove();
                    job = j;
                    break;
                }
            }
            if (job != null) {
                key = e.getKey();
                q = e.getValue();
                break;
            }
        }
        if (job == null) return null;
        lanes.remove(key);
        if (!q.isEmpty()) lanes.put(key, q); // to the back: the other lanes go first
        int left = mPerLane.get(job.lane) - 1;
        if (left == 0) {
            mPerLane.remove(job.lane);
        } else {
            mPerLane.put(job.lane, left);
        }
        mTotal--;
        return job;
    }
}
