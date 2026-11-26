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

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Checked VM answers by the content of the file: SHA-256 of the bytes plus the operation, its arguments and the
 * owner user of the image (DecodeService.ownerUser), never the process that asked: a system server or SystemUI that
 * asks for every user keeps each user's answers apart. Asking again for the same file costs nothing. Per owner user,
 * so the time an answer takes does not tell one user (or profile) what another one decoded lately. Only answers that
 * passed every check are stored, and only clean answers (OK, UNSUPPORTED, INVALID), never "unavailable". Bounded in
 * bytes, least recently used out first.
 *
 * <p>An entry holds a reference to its pixels' budget (Decoder.Charge), given back when it leaves: the pixels stay
 * charged while the cache holds them, once, also when a handle holds the same pixels.
 */
final class ResultCache {
    static final long MAX_BYTES = 24L << 20;
    static final int MAX_ENTRY_BYTES = 4 << 20;

    private static final class Key {
        final byte[] digest;
        final int op, a, b, c, d, e, user;
        final String shortcutLane;

        Key(byte[] digest, int op, int a, int b, int c, int d, int e, int user, String shortcutLane) {
            this.digest = digest;
            this.op = op;
            this.a = a;
            this.b = b;
            this.c = c;
            this.d = d;
            this.e = e;
            this.user = user;
            this.shortcutLane = shortcutLane;
        }

        @Override
        public boolean equals(Object o) {
            if (!(o instanceof Key)) return false;
            Key k = (Key) o;
            return op == k.op && a == k.a && b == k.b && c == k.c && d == k.d && e == k.e && user == k.user
                    && Objects.equals(shortcutLane, k.shortcutLane) && Arrays.equals(digest, k.digest);
        }

        @Override
        public int hashCode() {
            return Arrays.hashCode(digest) * 31 + op * 7 + a * 3 + b + c * 5 + d * 11 + e * 13 + user * 1009
                    + Objects.hashCode(shortcutLane) * 31;
        }
    }

    private static final class Entry {
        final GuestLink.Answer answer;
        final Decoder.Charge charge; // null when the answer has no charged pixels

        Entry(GuestLink.Answer answer, Decoder.Charge charge) {
            this.answer = answer;
            this.charge = charge;
        }
    }

    /** A cached answer and one more reference to its pixels' budget, which the taker gives back (or null). */
    static final class Hit {
        final GuestLink.Answer answer;
        final Decoder.Charge charge;

        Hit(GuestLink.Answer answer, Decoder.Charge charge) {
            this.answer = answer;
            this.charge = charge;
        }
    }

    private final LinkedHashMap<Key, Entry> mMap = new LinkedHashMap<>(64, 0.75f, true);
    private long mBytes;

    static byte[] digest(byte[] file, int len) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            md.update(file, 0, len);
            return md.digest();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    static Object key(byte[] digest, int op, int a, int b, int user) {
        return key(digest, op, a, b, 0, 0, 0, user);
    }

    /** The key of a request with three more arguments (a region's width, height and sample size). */
    static Object key(byte[] digest, int op, int a, int b, int c, int d, int e, int user) {
        return new Key(digest, op, a, b, c, d, e, user, null);
    }

    /** A worker-failure refusal for the same bytes and operation within an authenticated shortcut recipient lane. */
    static Object shortcutRefusalKey(Object key, String lane) {
        Key k = (Key) key;
        return new Key(k.digest, k.op, k.a, k.b, k.c, k.d, k.e, Decoder.NO_USER, lane);
    }

    /** The answer, with one more reference to its pixels' budget for the caller, or null. */
    synchronized Hit get(Object key) {
        Entry e = mMap.get((Key) key);
        if (e == null) return null;
        return new Hit(e.answer, e.charge != null ? e.charge.retain() : null);
    }

    // Host checks only: runs at the start of every put (a fault there, such as an OutOfMemoryError).
    static volatile Runnable sPutForTest;
    // Host checks only: runs right before an entry goes into the map (a fault there).
    static volatile Runnable sInsertForTest;

    /**
     * Keeps the answer, with a reference of its own to charge (when not null), taken once the entry is in the map: a
     * failed insertion takes none.
     */
    synchronized void put(Object key, GuestLink.Answer answer, Decoder.Charge charge) {
        Runnable fault = sPutForTest;
        if (fault != null) fault.run();
        long size = sizeOf(answer);
        if (size > MAX_ENTRY_BYTES) return;
        Key k = (Key) key;
        Entry added = new Entry(answer, charge);
        Entry old;
        try {
            Runnable insert = sInsertForTest;
            if (insert != null) insert.run();
            old = mMap.put(k, added);
        } catch (Throwable t) {
            // A map that failed as it grew may hold the entry already: it goes, it never took a reference.
            if (mMap.get(k) == added) mMap.remove(k);
            throw t;
        }
        // The entry is in: only now does it take its reference to the pixels' budget.
        if (charge != null) {
            try {
                charge.retain();
            } catch (RuntimeException e) {
                mMap.remove(k);
                if (old != null) drop(old);
                throw e;
            }
        }
        if (old != null) drop(old);
        mBytes += size;
        Iterator<Map.Entry<Key, Entry>> it = mMap.entrySet().iterator();
        while (mBytes > MAX_BYTES && it.hasNext()) {
            Entry e = it.next().getValue();
            it.remove();
            drop(e);
        }
    }

    synchronized void clear() {
        for (Entry e : mMap.values()) {
            if (e.charge != null) e.charge.release();
        }
        mMap.clear();
        mBytes = 0;
    }

    /**
     * Drops the least recently used entry whose pixels nothing else holds, so their budget goes back at once: of any
     * lane, or only of lane when it is not null. False when there is none.
     */
    synchronized boolean evictOnlyHeldHere(String lane) {
        Iterator<Map.Entry<Key, Entry>> it = mMap.entrySet().iterator();
        while (it.hasNext()) {
            Entry e = it.next().getValue();
            if (e.charge != null && e.charge.refs() == 1 && (lane == null || lane.equals(e.charge.lane))) {
                it.remove();
                drop(e);
                return true;
            }
        }
        return false;
    }

    synchronized long bytes() {
        return mBytes;
    }

    // With this held: an entry left the map.
    private void drop(Entry e) {
        mBytes -= sizeOf(e.answer);
        if (e.charge != null) e.charge.release();
    }

    // The memory an entry keeps: its pixels, a gain map, an animation's frame durations, and the rest roughly.
    static long sizeOf(GuestLink.Answer a) {
        return 1024 + (a.pixels != null ? a.pixels.length : 0) + (a.gainPixels != null ? a.gainPixels.length : 0)
                + (a.durations != null ? 4L * a.durations.length : 0);
    }
}
