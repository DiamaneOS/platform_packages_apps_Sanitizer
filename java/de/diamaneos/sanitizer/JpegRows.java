/* Copyright (C) 2026 DiamaneOS */
package de.diamaneos.sanitizer;

import java.io.IOException;

/**
 * The rows of one admitted OP_JPEG_ROWS request: the caller's handle reads them from the link stripe by stripe, each
 * once and in order, then the trailer. Its lane thread keeps the request in the VM until the stream ends: at the
 * trailer, a close (the handle went, a wrong read), an error or the deadline.
 */
final class JpegRows {
    static final int STRIPE_BYTES = 256 << 10; // IDecodeService.MAX_STRIPE_BYTES, the one buffer a read holds
    final int width, height, stripeRows, stripes;
    private final GuestLink mLink;
    private final long mDeadline;
    private final Scheduler.Clock mClock;
    private final Object mEnd = new Object();
    private volatile boolean mClosed;
    private boolean mEnded; // guarded by mEnd
    private Runnable mLeave; // guarded by mEnd
    private int mTaken, mSourceError = -1; // guarded by this, the clean trailer's: 0, 2 cut short or 3 malformed
    private IOException mFailure; // guarded by this

    JpegRows(GuestLink link, int width, int height, long deadline, Scheduler.Clock clock) {
        mLink = link;
        this.width = width;
        this.height = height;
        stripeRows = STRIPE_BYTES / (width * 4);
        stripes = (height + stripeRows - 1) / stripeRows;
        mDeadline = deadline;
        mClock = clock;
    }

    /** Stripe index, then at index stripes the trailer's source error as one byte. Null, and the stream ends. */
    synchronized byte[] read(int index) {
        boolean more = false;
        try {
            if (!mClosed && index == mTaken && index < stripes) {
                byte[] out = new byte[Math.min(stripeRows, height - index * stripeRows) * width * 4];
                mLink.rows(out, out.length, mDeadline);
                mTaken++;
                more = true;
                return out;
            }
            if (!mClosed && index == mTaken && index == stripes) {
                int end = mLink.rows(null, 0, mDeadline);
                mSourceError = end == GuestLink.OK ? 0 : end == GuestLink.INCOMPLETE ? 2
                        : end == GuestLink.MALFORMED ? 3 : -1;
            }
        } catch (IOException e) {
            mFailure = e;
        } finally {
            if (!more) close();
        }
        return index == stripes && mSourceError >= 0 ? new byte[] {(byte) mSourceError} : null;
    }

    /** Never waits for a read under way: the lane thread then ends the request. */
    void close() {
        mClosed = true;
        synchronized (mEnd) {
            mEnd.notifyAll();
        }
    }

    /** The caller's admission slot is given back when the stream ends: false when it ended already. */
    boolean keepLane(Runnable leave) {
        synchronized (mEnd) {
            if (mEnded) return false;
            mLeave = leave;
            return true;
        }
    }

    /** The lane thread: true when every row and a clean trailer were read, so the link is in step again. */
    boolean await() throws IOException {
        Runnable leave;
        synchronized (mEnd) {
            for (long left; !mClosed && (left = mDeadline - mClock.now()) > 0; ) {
                try {
                    mEnd.wait(left);
                } catch (InterruptedException e) {
                    break;
                }
            }
            mClosed = true;
            mEnded = true;
            leave = mLeave;
        }
        try {
            synchronized (this) { // a read under way ends first
                if (mFailure != null) throw mFailure;
                return mSourceError >= 0;
            }
        } finally {
            if (leave != null) leave.run();
        }
    }
}
