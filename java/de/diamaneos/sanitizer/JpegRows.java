/* Copyright (C) 2026 DiamaneOS */
package de.diamaneos.sanitizer;

import java.io.IOException;
import java.io.InterruptedIOException;

/**
 * The rows of one admitted OP_JPEG_ROWS request: the caller's handle reads them from the link stripe by stripe, each
 * once and in order, then the trailer. The request holds the big lane only while it is read: when a VM restart is
 * pending, when other work wants the lane (after {@link #TURN_MILLIS} of its own, or once not read for
 * {@link #WAIT_MILLIS}), or when not read for {@link #IDLE_MILLIS}, it gives the lane up between stripes and parks.
 * Its next read sends it to the queue again, and the VM goes on from the next stripe's row. The final pixel stripe
 * reads the trailer on the same turn and frees the lane at once, so a stream never parks with zero pixel rows left.
 *
 * <p>Every state has one cleanup path for the request's input, source descriptor and admission slot: the big-lane
 * thread in ACTIVE_IDLE, ACTIVE_READING, PARKING and queued RESUMING, this object in PARKED, and the reading thread
 * if re-enqueue fails.
 */
final class JpegRows {
    static final int STRIPE_BYTES = 256 << 10; // IDecodeService.MAX_STRIPE_BYTES, the one buffer a read holds
    static final long IDLE_MILLIS = 1000;
    static final long TURN_MILLIS = 500;
    static final long WAIT_MILLIS = 250;
    /** The longest one stripe may take to come from the VM (a resumed one skips rows first). */
    static final long STRIPE_MILLIS = 4000;

    /** What a turn of the lane thread ended in. */
    enum Turn { DONE, PARKED, ENDED }

    /** Single state of the stream, guarded by mLock. */
    enum State { ACTIVE_IDLE, ACTIVE_READING, PARKING, PARKED, RESUMING, ENDED }

    interface Lane {
        /** Whether other work wants the big lane or waits on a different user's VM run. */
        boolean wanted();

        /** Whether a VM restart or user switch is pending and needs the VM idle at once. */
        boolean restarting();

        /** The parked request goes to the queue again from firstRow: false when it cannot. */
        boolean resume(Decoder.Request r, int firstRow);

        /** A parked stream ended: the request's input and source go, as at a request's end. */
        void endParked(Decoder.Request r);
    }

    // Host checks only: runs right before confirmParked transitions PARKING to PARKED.
    static volatile Runnable sConfirmParkForTest;

    final int width, height, stripeRows, stripes;
    private final Lane mLane;
    private final Decoder.Request mRequest;
    private final long mDeadline;
    private final Scheduler.Clock mClock;
    private final Object mLock = new Object();

    // Guarded by mLock (pure leaf lock: never call into mLane, mLink or mLeave while held).
    private State mState = State.RESUMING;
    private GuestLink mLink;
    private boolean mCloseRequested, mYieldRequested, mLinkDone, mTrailerTaken, mWoken, mReaderActive;
    private int mTaken, mSourceError = -1, mVerdict = -1;
    private long mLeft, mLastRead, mAttachedAt;
    private IOException mFailure;
    private Runnable mLeave;

    JpegRows(Lane lane, Decoder.Request r, int width, int height, long deadline, Scheduler.Clock clock) {
        mLane = lane;
        mRequest = r;
        this.width = width;
        this.height = height;
        stripeRows = STRIPE_BYTES / (width * 4);
        stripes = (height + stripeRows - 1) / stripeRows;
        mDeadline = deadline;
        mClock = clock;
    }

    /** When this stream expires, matching the request deadline. */
    long deadline() {
        return mDeadline;
    }

    /** Wakes the lane thread waiting in await when a waiter or restart arrives. */
    void wake() {
        synchronized (mLock) {
            mWoken = true;
            mLock.notifyAll();
        }
    }

    /** True once the caller or deadline asked this stream to end, before a resumed turn hits the VM. */
    boolean isClosing() {
        synchronized (mLock) {
            return mCloseRequested || mState == State.ENDED || mClock.now() >= mDeadline;
        }
    }

    /** The lane thread: a turn's link, its header read. False when the stream ended meanwhile. */
    boolean attach(GuestLink link, int firstRow) {
        synchronized (mLock) {
            if (mState != State.RESUMING || mCloseRequested || mClock.now() >= mDeadline
                    || firstRow != mTaken * stripeRows || mTaken >= stripes) {
                mCloseRequested = true;
                mLock.notifyAll();
                return false;
            }
            mLink = link;
            mLeft = 4L * width * (height - firstRow);
            mAttachedAt = mLastRead = mClock.now();
            mYieldRequested = false;
            mState = State.ACTIVE_IDLE;
            mLock.notifyAll();
            return true;
        }
    }

    /** The lane thread: aborts on turn 1 when the caller already gave up before the handle was handed over. */
    void abortOnLane() {
        synchronized (mLock) {
            mCloseRequested = true;
            mLink = null;
            mState = State.ENDED;
            mLock.notifyAll();
        }
    }

    /**
     * The lane thread: holds the lane until the stream ends or parks. A failure on the link is thrown.
     * Queries mLane outside mLock so mLock remains a leaf lock.
     */
    Turn await() throws IOException {
        for (;;) {
            boolean restarting = mLane.restarting();
            boolean wanted = !restarting && mLane.wanted();
            synchronized (mLock) {
                if (mState == State.ENDED) {
                    if (mFailure != null) throw mFailure;
                    return mLinkDone ? Turn.DONE : Turn.ENDED;
                }
                if (mState == State.PARKING) return Turn.PARKED;
                long now = mClock.now();
                if (mCloseRequested || now >= mDeadline) {
                    mCloseRequested = true;
                    if (mState == State.ACTIVE_IDLE) {
                        mLink = null;
                        mState = State.ENDED;
                        mLock.notifyAll();
                        return Turn.ENDED;
                    }
                } else if (restarting
                        || (wanted && (now - mAttachedAt >= TURN_MILLIS || now - mLastRead >= WAIT_MILLIS))
                        || (mState == State.ACTIVE_IDLE && now - mLastRead >= IDLE_MILLIS)) {
                    if (mState == State.ACTIVE_IDLE) {
                        mLink = null;
                        mYieldRequested = false;
                        mState = State.PARKING;
                        mLock.notifyAll();
                        return Turn.PARKED;
                    }
                    mYieldRequested = true;
                }
                if (mWoken) {
                    mWoken = false;
                    continue;
                }
                long wait = Math.max(1, Math.min(WAIT_MILLIS / 2, Math.max(1, mDeadline - now)));
                try {
                    mLock.wait(wait);
                } catch (InterruptedException e) {
                    mCloseRequested = true;
                }
                mWoken = false;
            }
        }
    }

    /**
     * The lane thread, at the end of Decoder.end after the turn left the VM: hands cleanup ownership to PARKED.
     * Returns false when close or deadline arrived during PARKING, so Decoder.end completes terminal cleanup instead.
     */
    boolean confirmParked() {
        Runnable hook = sConfirmParkForTest;
        if (hook != null) hook.run();
        synchronized (mLock) {
            if (mState != State.PARKING) return false;
            if (mCloseRequested || mClock.now() >= mDeadline) {
                mCloseRequested = true;
                mState = State.ENDED;
                mLock.notifyAll();
                return false;
            }
            mState = State.PARKED;
            mLock.notifyAll();
            return true;
        }
    }

    /** The verdict of a worker that ended after the header (INVALID, INTERNAL, BUSY), -1 for none. */
    int verdict() {
        synchronized (mLock) {
            return mVerdict;
        }
    }

    /**
     * Stripe index, then at index stripes the cached trailer source error as one byte. Null ends the stream.
     * The final pixel stripe (stripes - 1) reads the trailer immediately so the stream never parks after all rows.
     */
    byte[] read(int index) {
        GuestLink link = null;
        long left = 0;
        long readStart = 0;
        synchronized (mLock) {
            if (index == stripes && mState == State.ENDED && mSourceError >= 0 && !mTrailerTaken
                    && mClock.now() < mDeadline) {
                mTrailerTaken = true;
                return new byte[] {(byte) mSourceError};
            }
            if (mReaderActive) {
                // Overlapping read on the same stream breaks the contract: end it.
                mCloseRequested = true;
                mLock.notifyAll();
                return null;
            }
            mReaderActive = true;
        }
        try {
        for (;;) {
            int resumeFrom = -1;
            boolean endParkedNow = false;
            Runnable leaveNow = null;
            synchronized (mLock) {
                if (mState == State.ENDED || mCloseRequested || index != mTaken || index >= stripes
                        || mClock.now() >= mDeadline) {
                    mCloseRequested = true;
                    if (mState == State.PARKED) {
                        mState = State.ENDED;
                        leaveNow = takeLeaveLocked();
                        endParkedNow = true;
                    }
                    mLock.notifyAll();
                } else if (mState == State.PARKING || mState == State.RESUMING) {
                    waitLocked();
                    continue;
                } else if (mState == State.PARKED) {
                    mState = State.RESUMING;
                    resumeFrom = mTaken * stripeRows;
                } else if (mState == State.ACTIVE_IDLE) {
                    mState = State.ACTIVE_READING;
                    link = mLink;
                    left = mLeft;
                    readStart = mClock.now();
                    break;
                }
            }
            if (endParkedNow) {
                runEndParked(leaveNow);
                return null;
            }
            if (resumeFrom >= 0) {
                boolean offered = false;
                try {
                    offered = mLane.resume(mRequest, resumeFrom);
                } catch (Throwable t) {
                    offered = false;
                }
                if (!offered) {
                    Runnable leave;
                    synchronized (mLock) {
                        mCloseRequested = true;
                        mState = State.ENDED;
                        leave = takeLeaveLocked();
                        mLock.notifyAll();
                    }
                    runEndParked(leave);
                    return null;
                }
                continue;
            }
            return null;
        }

        byte[] out = null;
        int verdict = -1, sourceError = -1;
        IOException failure = null;
        boolean streamDeadlineHit = false;
        long until = Math.min(mDeadline, readStart + STRIPE_MILLIS);
        boolean boundedByStreamDeadline = until == mDeadline && mDeadline - readStart < STRIPE_MILLIS;
        try {
            byte[] stripe = new byte[Math.min(stripeRows, height - index * stripeRows) * width * 4];
            int status = link.rows(stripe, stripe.length, left - stripe.length, until);
            if (status != GuestLink.OK) {
                verdict = status;
            } else if (index == stripes - 1) {
                int end = link.rows(null, 0, 0, until);
                sourceError = end == GuestLink.OK ? 0 : end == GuestLink.INCOMPLETE ? 2
                        : end == GuestLink.MALFORMED ? 3 : -1;
                if (sourceError < 0) verdict = end;
                else out = stripe;
            } else {
                out = stripe;
            }
        } catch (IOException e) {
            if (e instanceof InterruptedIOException && boundedByStreamDeadline) {
                streamDeadlineHit = true;
            } else {
                failure = e;
            }
        }

        synchronized (mLock) {
            mLastRead = mClock.now();
            if (out != null && index < stripes - 1 && !mCloseRequested && mLastRead < mDeadline) {
                mTaken++;
                mLeft -= out.length;
                if (mYieldRequested) {
                    mYieldRequested = false;
                    mLink = null;
                    mState = State.PARKING;
                } else {
                    mState = State.ACTIVE_IDLE;
                }
            } else {
                if (out != null && index == stripes - 1) {
                    mTaken++;
                    mLeft = 0;
                    if (!mCloseRequested) mSourceError = sourceError;
                    mLinkDone = true;
                } else if (verdict >= 0) {
                    mVerdict = verdict;
                    mLinkDone = true;
                } else if (!streamDeadlineHit) {
                    mFailure = failure;
                }
                mCloseRequested = true;
                mLink = null;
                mState = State.ENDED;
            }
            mLock.notifyAll();
        }
        return out;
        } finally {
            synchronized (mLock) {
                mReaderActive = false;
                mLock.notifyAll();
            }
        }
    }

    /** The handle went, or a read was wrong: the lane thread ends an active or queued stream, a parked one ends here. */
    void close() {
        boolean endParkedNow = false;
        Runnable leaveNow = null;
        synchronized (mLock) {
            mCloseRequested = true;
            mSourceError = -1;
            if (mState == State.PARKED) {
                mState = State.ENDED;
                leaveNow = takeLeaveLocked();
                endParkedNow = true;
            }
            mLock.notifyAll();
        }
        if (endParkedNow) runEndParked(leaveNow);
    }

    /** The request ended on the lane: any waiting reader wakes and the admission slot goes back once. */
    void laneEnded() {
        Runnable leave;
        synchronized (mLock) {
            mCloseRequested = true;
            mLink = null;
            mState = State.ENDED;
            leave = takeLeaveLocked();
            mLock.notifyAll();
        }
        if (leave != null) leave.run();
    }

    /** The caller's admission slot is given back when the stream ends: false when it ended already. */
    boolean keepLane(Runnable leave) {
        synchronized (mLock) {
            if (mState == State.ENDED) return false;
            mLeave = leave;
            return true;
        }
    }

    private Runnable takeLeaveLocked() {
        Runnable leave = mLeave;
        mLeave = null;
        return leave;
    }

    private void runEndParked(Runnable leave) {
        try {
            mLane.endParked(mRequest);
        } finally {
            if (leave != null) leave.run();
        }
    }

    private void waitLocked() {
        long left = mDeadline - mClock.now();
        if (left <= 0) return;
        try {
            mLock.wait(left);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            mCloseRequested = true;
        }
    }
}
