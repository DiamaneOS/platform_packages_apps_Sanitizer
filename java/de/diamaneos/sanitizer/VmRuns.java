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

/**
 * The decoder VM's starts (GuestVm), each with its own number, and how each one ended. An end is recorded for the
 * start it belongs to, in one step under this record's own lock: a late callback of an earlier start can never mark a
 * later one stopped, and whether the current start runs is read from the same record. The lock is never held while
 * the VM is started, stopped or connected to, so a callback never waits for those.
 */
final class VmRuns {
    private int mCurrent; // the current start's number, 0 before the first
    private int mEnded; // every start up to this one ended
    private String mLastError = ""; // why the current start failed or ended, "" while none
    // How each of the last KEPT starts ended, recorded once per start: the first of ASKED (this service stopped it)
    // and ON_ITS_OWN (it crashed, its kernel panicked) stays. A late callback of one start never touches another's.
    private static final int KEPT = 64;
    private static final byte ASKED = 1;
    private static final byte ON_ITS_OWN = 2;
    private final int[] mStart = new int[KEPT]; // the start a slot records
    private final byte[] mHow = new byte[KEPT]; // and how it ended, 0 while not told

    // Host checks only: runs in ended() before the end is recorded (where an earlier version read the current start
    // and wrote a shared flag in two steps).
    static volatile Runnable sBeforeEndForTest;

    /** A new start: its number. Every earlier start counts as ended from now on. */
    synchronized int begin() {
        mEnded = mCurrent;
        mCurrent++;
        mLastError = "";
        mStart[mCurrent % KEPT] = mCurrent;
        mHow[mCurrent % KEPT] = 0;
        notifyAll();
        return mCurrent;
    }

    // With this held: records how that start ended, unless it was told already or the start is too old to keep.
    private void record(int start, byte how) {
        int i = start % KEPT;
        if (start <= 0 || mStart[i] != start || mHow[i] != 0) return;
        mHow[i] = how;
    }

    // With this held: how that start ended, 0 while not told (or too old to know).
    private byte how(int start) {
        int i = start % KEPT;
        return start > 0 && mStart[i] == start ? mHow[i] : 0;
    }

    synchronized int current() {
        return mCurrent;
    }

    /** Whether the current start runs: begun and not ended. */
    synchronized boolean running() {
        return mCurrent > 0 && mEnded < mCurrent && how(mCurrent) == 0;
    }

    /** Whether that start is the current one and runs. */
    synchronized boolean running(int start) {
        return start == mCurrent && mEnded < start && how(start) == 0;
    }

    /** This service requested a stop. It is no confirmation that teardown completed. */
    synchronized void stopping() {
        if (mCurrent == 0) return;
        record(mCurrent, ASKED);
        notifyAll();
    }

    /** Only a successful platform stop or a stopped callback confirms teardown. */
    synchronized boolean confirmed(int start) {
        return start > 0 && mEnded >= start;
    }

    /** An error callback makes a start unusable, but is no stopped callback. */
    synchronized void error(int start, String error) {
        record(start, ON_ITS_OWN);
        if (start == mCurrent) mLastError = error;
        notifyAll();
    }

    /**
     * That start ended: a callback (an error or a stop) or a start that failed. error is the reason to keep for it,
     * or null. On its own unless this service had stopped it. Nothing changes for any other start.
     */
    void ended(int start, String error) {
        Runnable hook = sBeforeEndForTest;
        if (hook != null) hook.run();
        synchronized (this) {
            mEnded = Math.max(mEnded, start);
            record(start, ON_ITS_OWN);
            if (start == mCurrent && error != null) mLastError = error;
            notifyAll();
        }
    }

    /** Why the current start failed or ended, as told, or "". */
    synchronized String lastError() {
        return mLastError;
    }

    /** Sets why the current start cannot run (a test's hold). */
    synchronized void error(String error) {
        mLastError = error;
    }

    /**
     * Whether that start ended on its own (it crashed, its kernel panicked), not stopped by this service. Waits up to
     * waitMillis for an end not told yet.
     */
    synchronized boolean endedOnItsOwn(int start, long waitMillis) {
        long until = System.nanoTime() + waitMillis * 1000000L;
        for (;;) {
            byte how = how(start);
            if (how != 0) return how == ON_ITS_OWN;
            long left = (until - System.nanoTime()) / 1000000L;
            if (left <= 0) return false;
            try {
                wait(left);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return false;
            }
        }
    }
}
