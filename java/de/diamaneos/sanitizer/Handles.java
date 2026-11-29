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

import java.security.SecureRandom;
import java.util.HashMap;
import java.util.Iterator;
import java.util.Map;

/**
 * Decoded images held for their callers behind random handles, read in stripes (DecodeService). Per caller uid and
 * owner user at most {@link #PER_CALLER} at once, each for at most its timeout. A handle keeps a reference to its
 * pixels' budget (Decoder.Charge), taken over from the request, never a second charge: the pixels stay charged to the
 * lane that made them until the last handle or cache entry holding them goes. Thread-safe.
 */
final class Handles {
    static final int PER_CALLER = 16;
    // Host checks only: runs right before a handle goes into the table (a fault there).
    static volatile Runnable sInsertForTest;

    /** One decoded image of a caller. */
    static final class Held {
        final int uid;
        final int owner; // the owner user of the image
        final byte[] pixels;
        final int width, height, stripeRows, bytesPerPixel;
        // Ultra HDR: the gain map, if any, read through readGainmapStripe.
        byte[] gain;
        int gainWidth, gainHeight, gainStripeRows;
        JpegRows rows; // a one-pass JPEG: its stripes come from the stream, pixels is null
        private Decoder.Charge mCharge;
        private long mExpires;

        Held(int uid, int owner, byte[] pixels, int width, int height, int stripeRows) {
            this(uid, owner, pixels, width, height, stripeRows, 4);
        }

        Held(int uid, int owner, byte[] pixels, int width, int height, int stripeRows, int bytesPerPixel) {
            if (bytesPerPixel != 4 && bytesPerPixel != 8) throw new IllegalArgumentException("pixel stride");
            this.bytesPerPixel = bytesPerPixel;
            this.uid = uid;
            this.owner = owner;
            this.pixels = pixels;
            this.width = width;
            this.height = height;
            this.stripeRows = stripeRows;
        }
    }

    private final Decoder mDecoder;
    private final Scheduler.Clock mClock;
    private final long mTimeoutMillis;
    private final SecureRandom mRandom = new SecureRandom();
    private final Map<Long, Held> mHandles = new HashMap<>(); // guarded by this

    Handles(Decoder decoder, Scheduler.Clock clock, long timeoutMillis) {
        mDecoder = decoder;
        mClock = clock;
        mTimeoutMillis = timeoutMillis;
    }

    /**
     * Keeps h behind a new random nonzero handle, with the request's reference to its pixels' budget (Decoder.Charge),
     * taken from the request only once the handle is in the table: until then, and whenever no handle is made, the
     * request keeps it and its caller gives it back. 0 when the caller holds PER_CALLER handles of that owner user
     * already (counted as a handle refusal: the caller's handles are released or expire soon).
     */
    synchronized long add(Held h, Decoder.Request r) {
        expire();
        int held = 0;
        for (Held x : mHandles.values()) if (x.uid == h.uid && x.owner == h.owner) held++;
        if (held >= PER_CALLER) {
            mDecoder.refused(Decoder.FOR_HANDLE, lane(h.uid, h.owner), h.pixels != null ? h.pixels.length : 0,
                    "the caller holds " + held + " decoded images");
            return 0;
        }
        Long handle;
        do {
            handle = mRandom.nextLong();
        } while (handle == 0 || mHandles.containsKey(handle));
        long expires = mClock.now() + mTimeoutMillis;
        h.mExpires = h.rows != null ? Math.min(expires, h.rows.deadline()) : expires;
        try {
            Runnable insert = sInsertForTest;
            if (insert != null) insert.run();
            mHandles.put(handle, h);
        } catch (Throwable t) {
            // A table that failed as it grew may hold the handle already: it goes, the request keeps its charge.
            if (mHandles.get(handle) == h) mHandles.remove(handle);
            throw t;
        }
        h.mCharge = r.takeCharge();
        return handle;
    }

    /** The caller's image behind handle, or null (none, expired, or another caller's). */
    synchronized Held get(long handle, int uid) {
        expire();
        Held h = mHandles.get(handle);
        return h != null && h.uid == uid ? h : null;
    }

    // Host checks only: runs while a stripe is copied (a release or an expiry at that moment).
    static volatile Runnable sCopyForTest;

    /**
     * Stripe index of the caller's image behind handle (gain: of its gain map), copied out, or null (no such handle,
     * no gain map, an index past the end). Copied with this held: a release or an expiry meanwhile waits until the
     * copy is done, so the pixels stay charged while they are read (a stripe is at most MAX_STRIPE_BYTES).
     */
    byte[] stripe(long handle, int uid, int index, boolean gain) {
        JpegRows rows = rows(handle, uid, gain);
        return rows != null ? rows.read(index) : copy(handle, uid, index, gain);
    }

    // A stream's reads wait on the stream itself, never with this table held.
    private synchronized JpegRows rows(long handle, int uid, boolean gain) {
        Held h = get(handle, uid);
        return h == null || gain ? null : h.rows;
    }

    private synchronized byte[] copy(long handle, int uid, int index, boolean gain) {
        Held h = get(handle, uid);
        if (h == null || (gain && h.gain == null)) return null;
        int rowsPer = gain ? h.gainStripeRows : h.stripeRows;
        int height = gain ? h.gainHeight : h.height;
        long first = (long) index * rowsPer;
        if (index < 0 || first >= height) return null;
        int rows = (int) Math.min(rowsPer, height - first);
        int stride = gain ? h.gainWidth * 4 : h.width * h.bytesPerPixel;
        byte[] out = new byte[rows * stride];
        Runnable copying = sCopyForTest;
        if (copying != null) copying.run();
        System.arraycopy(gain ? h.gain : h.pixels, (int) (first * stride), out, 0, out.length);
        return out;
    }

    /** The caller lets go of handle (nothing when it is not the caller's). */
    synchronized void release(long handle, int uid) {
        Held h = mHandles.get(handle);
        if (h != null && h.uid == uid) drop(handle, h);
        expire();
    }

    /** Lets go of every handle that timed out. */
    synchronized void expire() {
        long now = mClock.now();
        Iterator<Map.Entry<Long, Held>> it = mHandles.entrySet().iterator();
        while (it.hasNext()) {
            Held h = it.next().getValue();
            if (h.mExpires <= now) {
                it.remove();
                if (h.rows != null) h.rows.close();
                if (h.mCharge != null) h.mCharge.release();
                h.mCharge = null;
            }
        }
    }

    synchronized int count() {
        return mHandles.size();
    }

    // With this held.
    private void drop(long handle, Held h) {
        mHandles.remove(handle);
        if (h.rows != null) h.rows.close();
        if (h.mCharge != null) h.mCharge.release();
        h.mCharge = null;
    }

    // The name of a caller's handles in the refusal log: its uid and the owner user.
    static String lane(int uid, int owner) {
        return "uid:" + uid + "/user:" + owner;
    }
}
