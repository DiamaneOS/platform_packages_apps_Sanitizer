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

import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.Executor;

/**
 * Reads of the callers' files on reader threads, so a read that never returns (a stalled FUSE file, a pipe whose
 * writer stopped) costs a reader thread, never a binder thread for longer than the read's own time.
 *
 * <p>A reader takes a slot before it starts, held until the reader thread itself ends, also when its caller stopped
 * waiting. No binder thread ever waits for a slot: a read past an allowance is refused at once ("try again later").
 * The allowances: per lane (the package that supplied the bytes, per owner user) {@link #PER_LANE} slots, and none
 * while {@link #STUCK_PER_LANE} of its reads are stuck (their caller stopped waiting before they ended). Per caller
 * (the binder caller's full uid, whatever lanes it names) {@link #WAITING_PER_CALLER} reads waited on at once and
 * {@link #PER_CALLER} slots. Of the hard {@link #ALL} service slots, {@link #FIRST_READS} are reserved for callers
 * holding none. When all slots are stalled, every further read is refused until a reader ends.
 *
 * <p>Exactly one side takes what a read made: the waiting caller if the reader published it in time, else the reader,
 * which drops it (gives back its budget, closes its source). Publication and the caller giving up are decided under
 * one lock. The caller's descriptor is closed by the reader when it ends, or here when no reader starts.
 */
final class Reads {
    static final int PER_LANE = 4;
    static final int STUCK_PER_LANE = 2;
    static final int WAITING_PER_CALLER = 4;
    static final int PER_CALLER = 16;
    static final int ALL = 32;
    static final int FIRST_READS = 4;

    /** A read on the reader thread. */
    interface Read<T> {
        T read();
    }

    /** Gives back what a read made when nobody takes it. */
    interface Drop<T> {
        void drop(T made);
    }

    // Host checks only: runs on the reader thread once its result is published or dropped, before it ends.
    static volatile Runnable sAfterPublishForTest;
    // Host checks only: runs where run sets a read up, before anything is allocated (a fault there).
    static volatile Runnable sSetUpForTest;

    // Host checks only: an allocation fault while installing a lane entry.
    static volatile Runnable sLaneForTest;

    // Host checks only: a fault while removing an unused accounting entry.
    static volatile Runnable sCleanupForTest;

    // Host checks only: a fault while retiring the final waiter entry.
    static volatile Runnable sWaitedForTest;

    private final Executor mExecutor;
    private final Object mLock = new Object();
    // Per lane: [0] slots, [1] timed-out reads. Prepared before admission, changed in place until both reach zero.
    private final Map<String, int[]> mLanes = new HashMap<>(); // guarded by mLock
    private final Map<Integer, int[]> mCallers = new HashMap<>(); // per caller: [0] slots, [1] reads waited on
    private int mAll; // guarded by mLock

    Reads(Executor executor) {
        mExecutor = executor;
    }

    // One read's hand-over, guarded by itself.
    private static final class Handoff<T> {
        T made;
        boolean published;
        boolean abandoned;
        boolean stuck; // abandoned at the deadline: counted as stuck until the reader ends
    }

    /**
     * Runs read on a reader thread for caller (a binder caller's uid) and waits at most waitMillis for it. Returns
     * what it made, owned by the caller from then on, or null: no slot (refused at once), the read did not end in
     * time, or this thread was interrupted. close always runs exactly once (the caller's descriptor), also when
     * setting the read up fails.
     */
    <T> T run(int caller, String lane, Read<T> read, Drop<T> drop, Runnable close, long waitMillis) {
        long until = System.nanoTime() + waitMillis * 1000000L;
        boolean started = false;
        Integer who = null;
        Handoff<T> h = null;
        try {
            LifecycleFaults.at("read-setup");
            Runnable fault = sSetUpForTest;
            if (fault != null) fault.run();
            who = caller; // boxed once: giving the slot back allocates nothing
            h = new Handoff<>();
            if (!slot(who, lane)) return null;
            try {
                Integer reader = who;
                Handoff<T> handoff = h;
                LifecycleFaults.at("read-submit");
                mExecutor.execute(() -> reader(reader, lane, read, drop, close, handoff));
                started = true;
            } finally {
                if (!started) {
                    try {
                        end(who, lane, false);
                    } finally {
                        waited(who);
                    }
                }
            }
        } finally {
            if (!started) close.run();
        }
        boolean interrupted = false;
        try {
            synchronized (h) {
                while (!h.published) {
                    long left = (until - System.nanoTime()) / 1000000L;
                    if (left <= 0) break;
                    try {
                        h.wait(left);
                    } catch (InterruptedException e) {
                        interrupted = true;
                        break;
                    }
                }
                if (!h.published) {
                    // Given up: the reader drops what it makes. Counted as stuck only when the time ran out.
                    h.abandoned = true;
                    h.stuck = !interrupted;
                    if (h.stuck) stuck(lane, 1);
                }
            }
        } finally {
            waited(who);
        }
        if (interrupted) Thread.currentThread().interrupt();
        return h.published ? h.made : null;
    }

    private <T> void reader(Integer caller, String lane, Read<T> read, Drop<T> drop, Runnable close, Handoff<T> h) {
        T made = null;
        boolean stuck = false;
        try {
            made = read.read();
        } catch (Throwable t) {
            made = null; // nothing made, nothing to give back: a read gives back what it took when it fails
        } finally {
            boolean dropIt;
            synchronized (h) {
                dropIt = h.abandoned;
                stuck = h.stuck;
                if (!dropIt) {
                    h.made = made;
                    h.published = true;
                    h.notifyAll();
                }
            }
            try {
                if (dropIt && made != null) drop.drop(made);
            } finally {
                try {
                    close.run();
                } finally {
                    try {
                        LifecycleFaults.at("read-publish");
                        Runnable hook = sAfterPublishForTest;
                        if (hook != null) hook.run();
                    } finally {
                        end(caller, lane, stuck);
                    }
                }
            }
        }
    }

    // Takes a reader slot for the caller's read of lane, and counts the read as waited on, or refuses at once.
    private boolean slot(Integer caller, String lane) {
        synchronized (mLock) {
            int[] l = mLanes.get(lane);
            if (l != null && (l[1] >= STUCK_PER_LANE || l[0] >= PER_LANE)) return false;
            int[] c = mCallers.get(caller);
            int slots = c != null ? c[0] : 0;
            if (slots >= PER_CALLER || (c != null && c[1] >= WAITING_PER_CALLER)) return false;
            if (mAll >= ALL || (mAll >= ALL - FIRST_READS && slots > 0)) return false;
            boolean newCaller = c == null;
            boolean newLane = l == null;
            try {
                if (newCaller) {
                    LifecycleFaults.at("read-caller");
                    c = new int[2];
                    mCallers.put(caller, c);
                    LifecycleFaults.at("read-caller-installed");
                }
                if (newLane) {
                    LifecycleFaults.at("read-lane");
                    l = new int[2];
                    Runnable fault = sLaneForTest;
                    if (fault != null) fault.run();
                    mLanes.put(lane, l);
                    LifecycleFaults.at("read-lane-installed");
                }
            } catch (Throwable t) {
                LifecycleFaults.at("read-rollback");
                // Remove only the tentative entries, including a put that installed its node before failing.
                if (newCaller && c != null && mCallers.get(caller) == c) mCallers.remove(caller);
                if (newLane && l != null && mLanes.get(lane) == l) mLanes.remove(lane);
                throw t;
            }
            // Both entries exist now. All counters change together without allocating or boxing a count.
            c[0]++;
            c[1]++;
            l[0]++;
            mAll++;
            return true;
        }
    }

    // A reader thread ended (or never started): its slot goes back, and its stuck count when it was counted.
    private void end(Integer caller, String lane, boolean stuck) {
        synchronized (mLock) {
            int[] l = mLanes.get(lane);
            l[0]--;
            if (stuck) l[1]--;
            mAll--;
            int[] c = mCallers.get(caller);
            c[0]--;
            mLock.notifyAll();
            // Commit every counter before optional removal, which can allocate when a map tree bin shrinks.
            try {
                LifecycleFaults.at("read-cleanup");
                Runnable fault = sCleanupForTest;
                if (fault != null) fault.run();
                if (l[0] == 0 && l[1] == 0) mLanes.remove(lane);
                if (c[0] == 0 && c[1] == 0) mCallers.remove(caller);
            } catch (OutOfMemoryError ignored) {
                // Empty entries may stay until reuse. Their removal must not fail a read or its submission cleanup.
            }
        }
    }

    // The caller's binder thread no longer waits on a read.
    private void waited(Integer caller) {
        synchronized (mLock) {
            int[] c = mCallers.get(caller);
            if (--c[1] == 0 && c[0] == 0) {
                try {
                    LifecycleFaults.at("read-waiter");
                    Runnable fault = sWaitedForTest;
                    if (fault != null) fault.run();
                    mCallers.remove(caller);
                } catch (OutOfMemoryError ignored) {
                    // A completed result already belongs to this caller. Optional cleanup cannot take it away.
                }
            }
        }
    }

    private void stuck(String lane, int delta) {
        synchronized (mLock) {
            mLanes.get(lane)[1] += delta;
        }
    }

    /** Reader slots held now: [0] in all, [1] of lane, [2] reads of lane counted as stuck. */
    int[] held(String lane) {
        synchronized (mLock) {
            int[] l = mLanes.get(lane);
            return new int[] {mAll, l != null ? l[0] : 0, l != null ? l[1] : 0};
        }
    }
}
