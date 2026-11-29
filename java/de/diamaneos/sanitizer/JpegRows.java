/* Copyright (C) 2026 DiamaneOS */
package de.diamaneos.sanitizer;

import java.io.IOException;

/**
 * The rows of one admitted OP_JPEG_ROWS request: the caller's handle reads them from the link stripe by stripe, each
 * once and in order, then the trailer. Its lane thread keeps the request in the VM, and so the big lane, until the
 * stream ends: at the trailer, a close (the handle went, a wrong read), an error, a worker's verdict after the header
 * or the request's deadline.
 */
final class JpegRows {
    static final int STRIPE_BYTES = 256 << 10; // IDecodeService.MAX_STRIPE_BYTES, the one buffer a read holds
    /** The longest one stripe may take to come from the VM. */
    static final long STRIPE_MILLIS = 4000;

    final int width, height, stripeRows, stripes;
    private final GuestLink mLink;
    private final long mDeadline;
    private final Scheduler.Clock mClock;
    private final Object mLock = new Object();
    // Guarded by mLock, never held while the link is read.
    private boolean mReading, mClosed, mEnded;
    private int mTaken, mSourceError = -1, mVerdict = -1;
    private long mLeft; // payload bytes still on the link
    private IOException mFailure;
    private Runnable mLeave;

    JpegRows(GuestLink link, int width, int height, long deadline, Scheduler.Clock clock) {
        mLink = link;
        this.width = width;
        this.height = height;
        stripeRows = STRIPE_BYTES / (width * 4);
        stripes = (height + stripeRows - 1) / stripeRows;
        mDeadline = deadline;
        mClock = clock;
        mLeft = 4L * width * height;
    }

    /**
     * The lane thread: waits until the stream ends. True when it ended with the trailer or a worker's verdict, so the
     * link is in step again. A failure on the link is thrown.
     */
    boolean await() throws IOException {
        synchronized (mLock) {
            for (;;) {
                long now = mClock.now();
                if (mFailure != null && !mReading) throw mFailure;
                if (mSourceError >= 0 || mVerdict >= 0) return true;
                if (mClosed || now >= mDeadline) {
                    mClosed = true;
                    if (!mReading) return false;
                }
                try {
                    mLock.wait(now < mDeadline ? mDeadline - now : 100);
                } catch (InterruptedException e) {
                    mClosed = true;
                }
            }
        }
    }

    /** The verdict of a worker that ended after the header (INVALID, INTERNAL, BUSY), -1 for none. */
    int verdict() {
        synchronized (mLock) {
            return mVerdict;
        }
    }

    /** Stripe index, then at index stripes the trailer's source error as one byte. Null, and the stream ends. */
    byte[] read(int index) {
        long left;
        synchronized (mLock) {
            if (mClosed || mReading || index != mTaken || index > stripes || mClock.now() >= mDeadline) {
                mClosed = true;
                mLock.notifyAll();
                return null;
            }
            mReading = true;
            left = mLeft;
        }
        byte[] out = null;
        int verdict = -1, sourceError = -1;
        IOException failure = null;
        try {
            long until = Math.min(mDeadline, mClock.now() + STRIPE_MILLIS);
            if (index < stripes) {
                byte[] stripe = new byte[Math.min(stripeRows, height - index * stripeRows) * width * 4];
                int status = mLink.rows(stripe, stripe.length, left - stripe.length, until);
                if (status == GuestLink.OK) out = stripe;
                else verdict = status;
            } else {
                int end = mLink.rows(null, 0, 0, until);
                sourceError = end == GuestLink.OK ? 0 : end == GuestLink.INCOMPLETE ? 2 : end == GuestLink.MALFORMED ? 3
                        : -1;
                if (sourceError < 0) verdict = end;
                else out = new byte[] {(byte) sourceError};
            }
        } catch (IOException e) {
            failure = e;
        }
        synchronized (mLock) {
            mReading = false;
            if (out != null && index < stripes) {
                mTaken++;
                mLeft -= out.length;
            } else {
                mSourceError = sourceError;
                mVerdict = verdict;
                mFailure = failure;
                mClosed = true;
            }
            mLock.notifyAll();
        }
        return out;
    }

    /** The handle went, or a read was wrong: the lane thread ends the request. */
    void close() {
        synchronized (mLock) {
            mClosed = true;
            mLock.notifyAll();
        }
    }

    /** The request ended on the lane: the caller's admission slot goes back. */
    void laneEnded() {
        Runnable leave;
        synchronized (mLock) {
            mClosed = true;
            mEnded = true;
            leave = mLeave;
            mLeave = null;
            mLock.notifyAll();
        }
        if (leave != null) leave.run();
    }

    /** The caller's admission slot is given back when the stream ends: false when it ended already. */
    boolean keepLane(Runnable leave) {
        synchronized (mLock) {
            if (mEnded) return false;
            mLeave = leave;
            return true;
        }
    }
}
