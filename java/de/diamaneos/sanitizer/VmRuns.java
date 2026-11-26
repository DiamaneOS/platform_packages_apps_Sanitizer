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

import android.os.SystemClock;
import android.system.virtualmachine.VirtualMachine.LifecycleOutcome;

/**
 * One generation under this record's monitor, independent of platform and scheduler locks.
 * ENDED -> STARTING requires its predecessor confirmed. The acquiring lane holds GuestVm through run.
 * STARTING -> RUNNING is a successful run return, unless a callback already changed the state.
 * STARTING/RUNNING/SWITCHING -> SWITCHING is a scheduler decision under mUsers, gating new work.
 * Any unconfirmed state -> FAILED records an error without proving exit. STOPPING can fail or repeat.
 * A lane claims paced recovery before inspection, link retirement or stop. Scheduler switches drain first,
 * direct request/link recovery can stop with a request in flight. No platform call holds this monitor.
 * Only the typed per-instance NEVER_LAUNCHED or CHILD_EXIT_OBSERVED receipt permits ENDED. Callback reasons,
 * status, stop and close cannot supply that evidence. Old and duplicate callbacks stay generation-scoped.
 * The first confirmed end wakes a retry immediately. Failed retirement still paces at 200 to 2000 ms.
 * Callbacks take only this monitor after querying the platform, never GuestVm or mUsers.
 * Queues own accepted jobs until worker claim, onward transfer commits atomically. Terminal cleanup returns
 * input, source, turn and reply custody exactly once. Missing evidence retains the instance and the user gate,
 * while expiring callers clean up when workers progress. The 64-slot reason history is not gate authority.
 */
final class VmRuns {
    enum State { STARTING, RUNNING, SWITCHING, STOPPING, ENDED, FAILED }
    private State mState = State.ENDED;
    private int mCurrent;
    private int mEnded;
    private String mLastError = "";
    private boolean mStarted, mRecoveryActive, mRecoveryPending;
    private long mFirstBlockedAt = -1;
    private String mBlockedReason = "";
    private LifecycleOutcome mOutcome = LifecycleOutcome.DEFINITELY_NEVER_LAUNCHED;
    static final long RETRY_MIN = 200, RETRY_MAX = 2000;
    private long mRetryAt, mRetryDelay = RETRY_MIN;
    private static final int KEPT = 64;
    private static final byte ASKED = 1, ON_ITS_OWN = 2, NEVER_LAUNCHED = 3;
    private final int[] mStart = new int[KEPT];
    private final byte[] mHow = new byte[KEPT];
    static volatile Runnable sBeforeEndForTest;

    synchronized int begin() {
        if (mCurrent > mEnded) throw new IllegalStateException("previous generation is not ended");
        mCurrent++;
        mState = State.STARTING;
        mLastError = "";
        mStarted = false;
        mRecoveryActive = mRecoveryPending = false;
        mFirstBlockedAt = -1;
        mBlockedReason = "";
        mOutcome = LifecycleOutcome.UNKNOWN;
        mRetryAt = 0;
        mRetryDelay = RETRY_MIN;
        mStart[mCurrent % KEPT] = mCurrent;
        mHow[mCurrent % KEPT] = 0;
        return mCurrent;
    }

    synchronized void started(int start) {
        if (start != mCurrent) return;
        mStarted = true;
        if (mState == State.STARTING) mState = State.RUNNING;
    }

    synchronized void switching(int start) {
        if (start == mCurrent && running()) {
            mState = State.SWITCHING;
            blocked("scheduler switch pending");
        }
    }

    synchronized boolean startSucceeded(int start) { return start == mCurrent && mStarted; }

    synchronized State state() { return mState; }
    synchronized int current() { return mCurrent; }
    synchronized boolean running() {
        return mCurrent > mEnded && (mState == State.STARTING || mState == State.RUNNING
                || mState == State.SWITCHING);
    }
    synchronized boolean running(int start) { return start == mCurrent && running(); }
    synchronized boolean confirmed(int start) { return start > 0 && start <= mEnded; }

    private void record(int start, byte how) {
        int i = start % KEPT;
        if (start > 0 && mStart[i] == start && mHow[i] == 0) mHow[i] = how;
    }
    private byte how(int start) {
        int i = start % KEPT;
        return start > 0 && mStart[i] == start ? mHow[i] : 0;
    }

    /** Every teardown entry, including link startup failure, shares this generation's single attempt schedule. */
    synchronized boolean claimRecovery(int start, long now) {
        if (start != mCurrent || now < mRetryAt) return false;
        mRecoveryActive = mRecoveryPending = true;
        blocked(confirmed(start) ? "host retirement pending" : "VM recovery pending");
        mRetryAt = now + mRetryDelay;
        mRetryDelay = Math.min(mRetryDelay * 2, RETRY_MAX);
        return true;
    }

    synchronized void recoveryReturned(int start) {
        if (start == mCurrent) mRecoveryActive = false;
    }

    synchronized void retired(int start) {
        if (start != mCurrent) return;
        mRecoveryPending = false;
        mRetryAt = 0;
    }

    synchronized long retryWait(int start, long now) {
        return start != mCurrent ? 0 : Math.max(0, mRetryAt - now);
    }

    synchronized void stopping() {
        if (mCurrent == 0 || confirmed(mCurrent)) return;
        blocked("guest teardown pending");
        record(mCurrent, ASKED);
        mState = State.STOPPING;
        notifyAll();
    }

    private void blocked(String reason) {
        if (mFirstBlockedAt < 0) mFirstBlockedAt = SystemClock.uptimeMillis();
        mBlockedReason = reason;
    }

    synchronized void startFailed(int start, LifecycleOutcome observation) {
        if (start != mCurrent || confirmed(start)) return;
        mState = State.FAILED;
        mLastError = "VM start failed";
        blocked("start outcome unknown");
        observe(start, observation);
        notifyAll();
    }

    synchronized void observe(int start, LifecycleOutcome outcome) {
        if (start <= 0 || (outcome != LifecycleOutcome.DEFINITELY_NEVER_LAUNCHED
                && outcome != LifecycleOutcome.CHILD_EXIT_OBSERVED)) return;
        if (start == mCurrent) mOutcome = outcome;
        if (outcome == LifecycleOutcome.DEFINITELY_NEVER_LAUNCHED) confirm(start, null, NEVER_LAUNCHED);
        else if (outcome == LifecycleOutcome.CHILD_EXIT_OBSERVED) ended(start, null);
    }

    synchronized void error(int start, String error) {
        if (start != mCurrent || confirmed(start)) return;
        mState = State.FAILED;
        mLastError = error;
        blocked(error);
        notifyAll();
    }

    private void confirm(int start, String error, byte how) {
        if (start <= 0 || start > mCurrent || confirmed(start)) return;
        mEnded = Math.max(mEnded, start);
        record(start, how);
        if (start == mCurrent) {
            mState = State.ENDED;
            mRetryAt = 0;
            if (error != null) mLastError = error;
        }
        notifyAll();
    }

    void ended(int start, String error) {
        try {
            Runnable hook = sBeforeEndForTest;
            if (hook != null) hook.run();
        } finally {
            synchronized (this) { confirm(start, error, ON_ITS_OWN); }
        }
    }

    synchronized void awaitEnd(int start, long millis) throws InterruptedException {
        long until = System.nanoTime() + millis * 1000000L;
        boolean endedAtEntry = confirmed(start);
        while (start == mCurrent && (endedAtEntry || !confirmed(start))) {
            long left = (until - System.nanoTime()) / 1000000L;
            if (left <= 0) return;
            wait(left);
        }
    }

    synchronized void detail(int start, String error) {
        if (start == mCurrent) mLastError = error;
    }

    synchronized String diagnostics(long now) {
        return "lifecycle generation=" + mCurrent + " state=" + mState + " outcome=" + mOutcome
                + " blocked=" + (mCurrent > mEnded && mFirstBlockedAt >= 0 || mRecoveryPending)
                + " first-blocked-uptime-ms=" + mFirstBlockedAt
                + " reason=" + mBlockedReason
                + " retry-status=" + (mRecoveryActive ? "in-progress" : mRecoveryPending
                        ? now < mRetryAt ? "waiting" : "due" : "idle")
                + " retry-in-ms=" + Math.max(0, mRetryAt - now)
                + " next-delay-ms=" + mRetryDelay;
    }

    synchronized String lastError() { return mLastError; }
    synchronized void error(String error) { mLastError = error; }

    synchronized boolean endedOnItsOwn(int start, long waitMillis) {
        long until = System.nanoTime() + waitMillis * 1000000L;
        for (;;) {
            byte how = how(start);
            if (how != 0) return how == ON_ITS_OWN;
            if (start > 0 && mStart[start % KEPT] != start) return false;
            long left = (until - System.nanoTime()) / 1000000L;
            if (left <= 0) return false;
            try { wait(left); }
            catch (InterruptedException e) { Thread.currentThread().interrupt(); return false; }
        }
    }
}
