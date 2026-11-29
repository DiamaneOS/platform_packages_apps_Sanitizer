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
import android.util.Log;

import java.io.IOException;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The decode service's core: the queue, the cache, the VM and its restarts, and one memory budget for everything the
 * service holds for callers (their files while read and queued, pixels from the VM's reply until the last cache entry
 * or handle that holds them goes: {@link Charge}). Every way to fail ends in an answer the caller treats as fail
 * closed: {@link #UNAVAILABLE} (ask again later), {@link #NO_ROOM} (ask again shortly) or a VM status. Nothing here
 * ever parses a file: the bytes go to the VM as they are.
 *
 * <p>Fairness comes before memory: each lane (the package that supplied the bytes) may have at most
 * {@link #MAX_ACTIVE_PER_LANE} requests in the service and a share of the budget ({@link #MAX_LANE_BYTES}, and never
 * more than half of what the other lanes leave), checked before anything is allocated, so one app cannot take the
 * budget from the others. A request holds its input or its answer, never both: the input's share goes back when the
 * VM's reply begins (no second attempt follows a reply), before the pixels are reserved.
 *
 * <p>Two clocks: a request's deadline bounds how long its caller waits (queue included). Once the VM works on it, the
 * call gets its own budget, longer than the VM's own worker limit, so a request that waited in the queue never cuts
 * the VM short. Only a VM that stays silent past that budget, or breaks the protocol, is restarted. A worker that died
 * (seccomp's kill, a crash, the CPU limit) costs no restart: it answers "unavailable", and the same file doing it
 * twice is answered INVALID from then on. A worker stopped for a reason outside the file (the VM's memory, a starved
 * CPU: BUSY) is never counted against the file.
 *
 * <p>One user's per-user content in the VM, as Android keeps it: every request names the Android user whose image it
 * is and whether it is shared or per-user content (DecodeService.shared). Shared images (SystemUI's, the system
 * server's own: Android decodes them for every user in one process) of every user may share a VM run, as long as it
 * took no per-user content. Per-user content (MediaProvider of a user, an app of a user, the system server's decodes
 * for such an app: Android decodes it in that user's processes) of a user only goes into a run that has held nothing
 * of another user since its start, shared images included, and once a run took per-user content of a user, it takes
 * nothing of another user any more, shared images included, until it ends: a VM that turned hostile on a user's file
 * could put that file into any later reply. Otherwise the requests in the VM finish, the VM stops (its memory goes
 * back to the pool, which zeroes it) and a fresh one starts. Requests a user waits on go first, in the order they
 * came, and a switch for them happens at once. Background work of a user the run may not take waits and is batched:
 * it gets the VM once the run's user has been idle for {@link #IDLE_SWITCH_MILLIS}, and a turn of its own once it
 * waited {@link #BACKGROUND_SWITCH_MILLIS}, even while users keep requests they wait on queued: a target, not counting
 * the wait for requests in the VM, the VM's stop and its start. Nothing is turned away for a switch: a
 * request only ends unanswered when its own deadline passes. Where a request meets the VM (bind), each VM start is
 * checked again for its whole life, whatever the queue did. Answers are cached per owner user, shared ones too.
 *
 * <p>Restarts are kept out of the way: while a user's per-user requests come (browsing), another user's shared images
 * wait until they pause ({@link #HOLD_PAUSE_MILLIS}, at most {@link #HOLD_MAX_MILLIS}, and the hold itself never longer
 * than {@link #HOLD_LIMIT_MILLIS}). After the hold, a run that took per-user content of another user ends first (once
 * the requests in it are done), and the held shared images get a fresh run and a turn before anything else. A run that
 * took images of two users restarts at the next idle moment ({@link #IDLE_RESTART_MILLIS} without requests), and so
 * does a run that is old or took many images (recycled), at most once per {@link Limits#idleRestartGapMillis}. Files or
 * the photo picker opening for a user the run may not take starts the switch at once ({@link #prepare}). The VM starts
 * again right after such a restart, so the next request finds it up.
 *
 * <p>An image whose decode brought the VM down (it died, or stopped answering) is refused at once for
 * {@link #POISON_MILLIS}, per owner user, when it was alone in the VM, or when it was there at two such ends. Such an
 * end is never counted as a worker's death on the file: only those make a lasting INVALID.
 */
final class Decoder implements GuestLink.Budget, JpegRows.Lane {
    private static final String TAG = "DecoderService";
    private static final String TAG_TIMING = "DecoderTiming";
    // A line per request (lane, queue wait, VM time, status): set on debuggable builds by the application.
    static volatile boolean sTimingLog;
    // The VM's users: every switch and VM start with its user, always. On debuggable builds also a line per request
    // (its user, VM start, wait and time), set by the application, for the release suite's proof that no two users'
    // images meet in one VM start.
    static final String TAG_USERS = "DecoderUsers";
    static volatile boolean sUserLog;
    // Host checks only: told the VM start and the user of every request sent to the VM.
    static volatile java.util.function.BiConsumer<Integer, Integer> sSentForTest;
    // Host checks only: told the VM start and every request sent to the VM, shared ones too, in the order sent.
    static volatile java.util.function.BiConsumer<Integer, Request> sAllSentForTest;
    // Host checks only: runs where a reply's reserved pixels become the request's charge (a fault there).
    static volatile Runnable sChargeForTest;

    // Host checks only: a fault after the queue handed out a request, before run accounting.
    static volatile java.util.function.Consumer<Request> sDequeuedForTest;

    // Host checks only: another lane replaces the VM just after acquisition returns.
    static volatile java.util.function.Consumer<GuestLink> sLinkedForTest;

    // Host checks only: a fault when a lane first allocates its request holder.
    static volatile Runnable sWorkerForTest;

    /** A request whose owner user is not known (IDecodeService.NO_USER): refused, never sent to the VM. */
    static final int NO_USER = -10000;
    /** Work with no user's image (a ping, the service's own test images): it may run in any user's VM. */
    static final int ANY_USER = Scheduler.ANY_USER;

    // Background work of a user not in the VM gets it once the VM's user was idle this long. Once it waited
    // BACKGROUND_SWITCH_MILLIS it gets a turn of its own, at most one such turn per BACKGROUND_SWITCH_MILLIS: a
    // scheduling target that does not count the wait for requests in the VM, the VM's stop and its start.
    static final long IDLE_SWITCH_MILLIS = 1500;
    static final long BACKGROUND_SWITCH_MILLIS = 15000;
    // While the run's user browses (its per-user requests come), another user's shared image waits for a pause this
    // long, at most HOLD_MAX_MILLIS: a notification's images have 2 s in all (the client's ImageBudget).
    static final long HOLD_PAUSE_MILLIS = 1500;
    static final long HOLD_MAX_MILLIS = 1500;
    // And the hold never lasts longer than this from the image's first queue, also across a restart. A limit on the
    // hold only: a run that took the browsing user's per-user content ends first, after the requests in it (a long
    // decode included), and the VM's stop and start come on top.
    static final long HOLD_LIMIT_MILLIS = 4000;
    // A turn (after a restart for them, these requests go before anything else): at most this many requests.
    static final int TURN_REQUESTS = 8;
    // An idle moment: no request for this long and none queued. A run that took images of two users, or a recycled
    // one, restarts then.
    static final long IDLE_RESTART_MILLIS = 3000;
    // An early switch (prepare) at most this often.
    static final long EARLY_SWITCH_GAP_MILLIS = 5000;
    // How long a VM's end is awaited after a connection broke on its own: a dead VM is told within milliseconds.
    static final long END_WAIT_MILLIS = 500;
    // An image that brought the VM down is refused at once this long, per owner user, at most POISON_PER_USER of them.
    static final long POISON_MILLIS = 30L * 60 * 1000;
    static final int POISON_PER_USER = 32;

    /** Limits of the idle restarts: fixed on user builds, lowered by a test on debuggable builds (DebugBuild). */
    interface Limits {
        /** A run this old is recycled at the next idle moment. */
        long recycleAgeMillis();

        /** A run that took this many images is recycled at the next idle moment. */
        int recycleImages();

        /** At most one restart when idle (to clean or to recycle) this often. */
        long idleRestartGapMillis();
    }

    static final Limits DEFAULT_LIMITS = new Limits() {
        @Override public long recycleAgeMillis() {
            return 3L * 60 * 60 * 1000;
        }

        @Override public int recycleImages() {
            return 2000;
        }

        @Override public long idleRestartGapMillis() {
            return 20000;
        }
    };
    static volatile Limits sLimits = DEFAULT_LIMITS;
    // A lane thread waiting for work looks at deadlines and waiting times again after this long.
    private static final long LOOK_AGAIN_MILLIS = 200;

    /** Not a VM status: the VM could not answer in time, try again later. */
    static final int UNAVAILABLE = -1;
    /** Not a VM status: the budget had no room for this request now (see reserve), try again shortly. */
    static final int NO_ROOM = -2;

    // What a refused reserve was for: a caller's file as it is read, the VM's reply, or a decoded image kept for its
    // caller (a handle). Refusals are counted per kind since the service started (HealthProvider).
    static final int FOR_INPUT = 0;
    static final int FOR_REPLY = 1;
    static final int FOR_HANDLE = 2;
    private static final String[] KINDS = {"input", "reply", "handle"};
    // At most one log line about refusals this often, on every build. It counts the refusals left out of the log.
    static final long REFUSAL_LOG_MILLIS = 10000;

    // Starting the VM and connecting: its own deadline.
    static final long LINK_BUDGET_MILLIS = 30000;
    // The call, once the link is up: longer than the VM's own worst case for an honest request. A worker runs at most
    // 30 s of wall time, and the broker starts one more worker after a BUSY only when the first ended within 5 s and
    // waits at most 6 s for memory first (41 s), then the answer crosses the link.
    static final long CALL_BUDGET_MILLIS = 60000;
    // Restart backoff after a failed start or a broken link: 1 s doubling to 5 minutes, never giving up.
    static final long BACKOFF_MIN = 1000;
    static final long BACKOFF_MAX = 300000;
    // Everything held for callers at once. A lane may hold at most MAX_LANE_BYTES, enough for the largest buffered
    // input or the largest answer (8 MP), which a request holds one after the other (see the class comment), and the
    // growth of a buffer read from a pipe (FdChannel.readInput). And it may hold at most half of what the other lanes
    // leave: then however many lanes are busy, the next one always finds room, at least for small files.
    static final long MAX_HELD_BYTES = 128L << 20;
    static final long MAX_LANE_BYTES = GuestLink.MAX_BUFFERED_BYTES + GuestLink.MAX_BUFFERED_BYTES / 4 + (1L << 20);
    // Requests one lane may have in the service at once (reading, queued or with the VM). Reads of the callers'
    // files have slots of their own (Reads).
    static final int MAX_ACTIVE_PER_LANE = 32;
    // A file that made a worker die this many times is answered INVALID from then on.
    static final int STRIKES = 2;

    /** One link and the start it belongs to, captured together under the VM lock. */
    static final class Connection {
        final GuestLink link;
        final int generation;
        final boolean reused;

        Connection(GuestLink link, int generation, boolean reused) {
            this.link = link;
            this.generation = generation;
            this.reused = reused;
        }
    }

    static final class Attempt { int generation; boolean started; }

    /** The VM as the decoder needs it (GuestVm, a fake one in the host checks). */
    interface Vm {
        /** Counts the VM's starts: a request that sees it change knows another request stopped the VM. */
        int generation();

        /**
         * A working link to the big or the small lane, starting the VM when needed. Throws when it does not come up
         * within the deadline: the start it tried is stopped then.
         */
        Connection link(boolean small, long deadline) throws IOException;

        default Connection link(boolean small, long deadline, Attempt attempt) throws IOException {
            attempt.started = false;
            attempt.generation = generation();
            Connection connection = link(small, deadline);
            attempt.generation = connection.generation;
            attempt.started = true;
            return connection;
        }

        default String diagnostics(long now) { return "lifecycle unavailable"; }

        default boolean probe(boolean small, int generation, long deadline) throws IOException { return false; }

        default long retryWait(int generation, long now) { return 0; }
        default boolean confirmed(int generation) { return false; }
        default void awaitEnd(int generation, long millis) throws InterruptedException { Thread.sleep(millis); }
        default void switching(int generation) {}

        void stop();

        /** Stops that VM start, only while it is the current one: a later start is never stopped for an older one. */
        void stop(int generation);

        boolean isRunning();

        /** Drops only the captured connection, keeping any replacement connection and VM. */
        void dropLink(boolean small, Connection connection);

        /** Whether the VM has the small lane. */
        boolean lanes();

        /** The vCPUs the VM was started with: a count, or how they were chosen. */
        String cpus();

        /** Why the last start failed, or "". */
        String lastError();

        /** Debuggable builds only: a test holds the VM down (stopped, no start) for now. */
        boolean heldDown();

        /**
         * Whether that VM start ended on its own (it crashed, its kernel panicked), not stopped by this service.
         * Waits up to {@code waitMillis} for an end not told yet.
         */
        boolean endedOnItsOwn(int generation, long waitMillis);
    }

    /** A regular file streamed to the VM in pieces: what was sent is hashed as it goes. */
    interface StreamedSource extends GuestLink.Source, java.io.Closeable {
        /** SHA-256 of every byte sent, or null unless the whole file was sent. */
        byte[] sentDigest();
    }

    private final Vm mVm;
    private final Scheduler.Clock mClock;
    // Two lanes into the VM, each with its own queue and thread, so small files never wait behind a large decode:
    // a file of at most GuestLink.SMALL_INPUT_BYTES goes to the small lane first, which sends it on to the big lane
    // when the VM finds it too large there (BIG_LANE). Urgent requests go first within each queue.
    private final Scheduler mScheduler = new Scheduler();
    private final Scheduler mSmall = new Scheduler();
    private final ResultCache mCache = new ResultCache();
    // Export numbers remain unique while requests, VM state or cached answers can survive.
    private final ExportDomains mExportDomains = new ExportDomains();
    private final Object mLock = new Object();
    private long mHeld;
    // Each lane's share of mHeld, changed in place: giving bytes back allocates nothing, so it cannot fail halfway.
    private final Map<String, long[]> mLaneHeld = new HashMap<>();
    private final int[] mRefusals = new int[KINDS.length]; // guarded by mLock
    private long mRefusalLoggedAt = Long.MIN_VALUE; // guarded by mLock
    private int mRefusalsUnlogged; // guarded by mLock
    private final Map<String, Integer> mActive = new HashMap<>();
    // Per user and file.
    private final Map<String, Integer> mStrikes = new LinkedHashMap<String, Integer>(64, 0.75f, true) {
        @Override
        protected boolean removeEldestEntry(Map.Entry<String, Integer> eldest) {
            return size() > 256;
        }
    };
    private final VmRetry mRetry = new VmRetry();
    private final Lane[] mLanes = {new Lane(), new Lane()};
    private final boolean mThreaded;
    // Per lane ([0] big, [1] small): held while the lane's thread talks to the VM, and when it last heard from it.
    private final java.util.concurrent.locks.ReentrantLock[] mLaneLock = {
        new java.util.concurrent.locks.ReentrantLock(), new java.util.concurrent.locks.ReentrantLock()};
    private final long[] mLastHeard = new long[2];
    private final int[] mHeardGeneration = {-1, -1};

    // The VM's run (from one restart to the next), guarded by mUsers. Lane threads wait on mUsers for work they may take.
    private final Object mUsers = new Object();
    private final java.util.concurrent.atomic.AtomicLong mSeq = new java.util.concurrent.atomic.AtomicLong();
    private int mVmUser = ANY_USER; // whose per-user content the run holds or is kept for, ANY_USER for nobody yet
    private boolean mVmHeld; // the run took per-user content of mVmUser: until then another user's may claim it
    // Every user whose image the run took, shared ones too: per-user content of a user goes only into a run of its own.
    private final java.util.TreeSet<Integer> mRunUsers = new java.util.TreeSet<>();
    private int mRunImages;
    private long mRunSince;
    private volatile boolean mRestart; // a restart is decided: it waits for the requests in the VM
    private volatile JpegRows mActiveRows; // the stream currently holding the big lane, woken on contention or restart
    private int mRestartTo = ANY_USER; // the user of the run after it
    private String mRestartKind = "";
    private boolean mSwitching; // a lane thread stops the VM for the restart
    private int mInVm; // requests a lane thread took and has not finished
    private int mInVmPerUser; // of them, per-user content (of the run's user)
    private long mLastUserWork; // when the run's user last had a per-user request taken or finished
    private long mRunServedAt = -1; // when the run first answered a per-user request of its user, -1 before
    private long mLastSharedWork = -1; // when a shared image of a user last went into the VM, -1 before
    private int mOnward; // requests the small lane is sending on to the big lane: in neither the VM nor a queue
    private long mLastActivity; // when a request of any user last came, was taken or finished
    private long mLastIdleRestart;
    private long mLastEarly;
    private long mSwitchStarted = -1; // when the last switch was decided, -1 once its first answer came
    private int mSwitches, mCleans, mRecycles, mEarly;
    // A turn: the requests a restart was for go into the fresh run before anything else, so none of them is passed
    // over by another switch. At most TURN_REQUESTS of them, named when the restart is decided (the one it is for and
    // the oldest others). Planned with the restart (mTurnPending), under way from its end until each of them ended:
    // one the small lane sends on to the big lane stays in the turn.
    private boolean mTurnPending;
    private boolean mTurn;
    private final java.util.HashSet<Scheduler.Job> mTurnMembers = new java.util.HashSet<>();
    private long mLastBackgroundTurn = Long.MIN_VALUE / 2; // when the last turn for aged background work was decided
    // Where requests meet the VM: the VM start (generation), the user whose per-user content it holds, and every user
    // whose image it got. And the requests in it now: one alone there when the VM went down is its likely cause.
    private int mBoundGeneration = -1;
    private int mBoundUser = ANY_USER;
    private final java.util.TreeSet<Integer> mBoundUsers = new java.util.TreeSet<>();
    private final java.util.ArrayList<Request> mInFlight = new java.util.ArrayList<>();
    private int mBoundRequests;
    // Images that brought the VM down, per owner user: digest to {ends seen, refused until}. Access ordered, bounded.
    private final Map<Integer, LinkedHashMap<String, long[]>> mPoison = new HashMap<>();

    /** The authenticated service selects an export in this Decoder's lifetime namespace. */
    int exportOwner(int user, int mode, String identity) {
        return mExportDomains.owner(user, mode, identity);
    }

    Decoder(Vm vm) {
        this(vm, SystemClock::uptimeMillis);
    }

    /** With a clock of its own: the host checks drive backoff and deadlines with a fake one. */
    Decoder(Vm vm, Scheduler.Clock clock) {
        this(vm, clock, true);
    }

    Decoder(Vm vm, Scheduler.Clock clock, boolean threaded) {
        mThreaded = threaded;
        mVm = vm;
        mClock = clock;
        long now = clock.now();
        mLastUserWork = now;
        mLastActivity = now;
        mRunSince = now;
        mLastIdleRestart = now - sLimits.idleRestartGapMillis();
        mLastEarly = now - EARLY_SWITCH_GAP_MILLIS;
        if (!threaded) return;
        Thread t = new Thread(() -> loop(mScheduler, false), "decoder-vm");
        t.setDaemon(true);
        t.start();
        if (vm.lanes()) {
            Thread small = new Thread(() -> loop(mSmall, true), "decoder-vm-small");
            small.setDaemon(true);
            small.start();
        }
    }

    Vm vm() {
        return mVm;
    }

    void clearCache() {
        mCache.clear();
    }

    // --- Admission and memory ---------------------------------------------------------------------------------------

    /** Lets a request of this lane into the service, or refuses it (its lane is busy). Pair with leave. */
    boolean admit(String lane) {
        synchronized (mLock) {
            int active = mActive.getOrDefault(lane, 0);
            if (active >= MAX_ACTIVE_PER_LANE) return false;
            mActive.put(lane, active + 1);
            return true;
        }
    }

    /** Requests of this lane in the service now (admit, leave). */
    int active(String lane) {
        synchronized (mLock) {
            return mActive.getOrDefault(lane, 0);
        }
    }

    void leave(String lane) {
        synchronized (mLock) {
            int active = mActive.getOrDefault(lane, 0) - 1;
            if (active <= 0) mActive.remove(lane); else mActive.put(lane, active);
        }
    }

    /** GuestLink takes the memory for a reply's pixels. */
    @Override
    public boolean reserve(String lane, long n) {
        return reserve(lane, n, FOR_REPLY);
    }

    /**
     * Takes n bytes for lane, or refuses: the refusal is counted for kind (FOR_*) and logged. Pixels only the result
     * cache still holds go first (the least recently used), so the cache never stands in a request's way: any lane's
     * when all lanes hold too much, only this lane's own when it is at its own limit (another lane's would not help).
     */
    boolean reserve(String lane, long n, int kind) {
        long laneHeld;
        long held;
        for (;;) {
            boolean ownLimit;
            synchronized (mLock) {
                long[] own = mLaneHeld.get(lane);
                laneHeld = own != null ? own[0] : 0;
                long others = mHeld - laneHeld;
                if (n >= 0 && mHeld + n <= MAX_HELD_BYTES && laneHeld + n <= MAX_LANE_BYTES
                        && (laneHeld + n) * 2 <= MAX_HELD_BYTES - others) {
                    if (own == null) {
                        own = new long[1];
                        mLaneHeld.put(lane, own); // nothing taken yet if this fails
                    }
                    own[0] += n;
                    mHeld += n;
                    return true;
                }
                held = mHeld;
                ownLimit = laneHeld + n > MAX_LANE_BYTES;
            }
            if (n < 0 || !mCache.evictOnlyHeldHere(ownLimit ? lane : null)) break;
        }
        refused(kind, lane, n, "the lane holds " + laneHeld + ", all lanes " + held + " of " + MAX_HELD_BYTES);
        return false;
    }

    /**
     * The budget of one pixel allocation of a VM reply, taken once when its pixels are read (GuestLink, FOR_REPLY)
     * and given back once, when the last reference goes: the request until its caller takes it or gives up, the
     * result cache, and each handle a caller holds. It stays charged to the lane that made the request (owner user
     * and package), whoever holds a reference: a cache hit of another lane of the same user takes one more reference
     * to the same charge, never a second one.
     */
    static final class Charge {
        private final Decoder mBudget;
        final String lane;
        final long bytes;
        private int mRefs = 1;

        Charge(Decoder budget, String lane, long bytes) {
            mBudget = budget;
            this.lane = lane;
            this.bytes = bytes;
        }

        /** One more reference: given back with release. */
        synchronized Charge retain() {
            if (mRefs <= 0) throw new IllegalStateException("charge given back already");
            mRefs++;
            return this;
        }

        /** Gives back one reference: the last one gives the bytes back to the budget. */
        void release() {
            boolean last;
            synchronized (this) {
                if (mRefs <= 0) throw new IllegalStateException("charge given back twice");
                last = --mRefs == 0;
            }
            if (last) mBudget.release(lane, bytes);
        }

        synchronized int refs() {
            return mRefs;
        }
    }

    /**
     * A request of lane gets NO_ROOM: counted for kind, and logged at most once per REFUSAL_LOG_MILLIS. The line
     * names the lane (owner user and package), the bytes asked and why, nothing of the file.
     */
    void refused(int kind, String lane, long asked, String why) {
        int unlogged;
        synchronized (mLock) {
            mRefusals[kind]++;
            long now = mClock.now();
            if (mRefusalLoggedAt != Long.MIN_VALUE && now - mRefusalLoggedAt < REFUSAL_LOG_MILLIS) {
                mRefusalsUnlogged++;
                return;
            }
            mRefusalLoggedAt = now;
            unlogged = mRefusalsUnlogged;
            mRefusalsUnlogged = 0;
        }
        Log.w(TAG, "no room for the " + KINDS[kind] + " of lane " + lane + ": " + asked + " bytes asked, " + why
                + (unlogged > 0 ? ", " + unlogged + " more refused since the last line" : ""));
    }

    /** Refusals since this decoder began, per kind: [FOR_INPUT], [FOR_REPLY], [FOR_HANDLE]. */
    int[] refusals() {
        synchronized (mLock) {
            return mRefusals.clone();
        }
    }

    // Host checks only: runs in release, before the ledger changes (a fault there).
    static volatile Runnable sReleaseForTest;

    /** Gives n bytes of lane back. Allocates nothing: the total and the lane's share change together or not at all. */
    @Override
    public void release(String lane, long n) {
        if (n == 0) return;
        synchronized (mLock) {
            long[] own = mLaneHeld.get(lane);
            mHeld -= n;
            if (own != null) own[0] -= n;
            try {
                LifecycleFaults.at("ledger-cleanup");
                Runnable fault = sReleaseForTest;
                if (fault != null) fault.run();
                if (own != null && own[0] <= 0) mLaneHeld.remove(lane);
            } catch (OutOfMemoryError ignored) {}
        }
    }

    long held() {
        synchronized (mLock) {
            return mHeld;
        }
    }

    /** Bytes the lane holds now. */
    long laneHeld(String lane) {
        synchronized (mLock) {
            long[] own = mLaneHeld.get(lane);
            return own != null ? own[0] : 0;
        }
    }

    /** Bytes the result cache holds now (its entries' pixels, some of them also held by handles). */
    long cacheBytes() {
        return mCache.bytes();
    }

    /** Starts the VM in the background, so the first request does not wait for it. */
    void warmUp() {
        Request ping = new Request(GuestLink.OP_PING, 0, 0, null, 0, 0, "", false, mClock.now() + CALL_BUDGET_MILLIS);
        ping.user = ANY_USER;
        offer(mScheduler, ping);
    }

    /** VM starts for a switch of user since this decoder began. */
    int switches() {
        synchronized (mUsers) {
            return mSwitches;
        }
    }

    /** Restarts when idle since this decoder began: [0] runs that took images of two users, [1] recycled runs. */
    int[] idleRestarts() {
        synchronized (mUsers) {
            return new int[] {mCleans, mRecycles};
        }
    }

    /** Early switches (prepare) since this decoder began. */
    int earlySwitches() {
        synchronized (mUsers) {
            return mEarly;
        }
    }

    /** The user whose images the VM holds, ANY_USER while it held none. */
    int vmUser() {
        synchronized (mUsers) {
            return mVmUser;
        }
    }

    private boolean offer(Scheduler queue, Request r) {
        r.queuedAt = mClock.now();
        if (r.mFirstQueuedAt == 0) r.mFirstQueuedAt = r.queuedAt;
        if (r.seq == 0) r.seq = mSeq.incrementAndGet(); // a request sent on keeps its place in the order
        boolean in = queue.offer(r);
        synchronized (mUsers) {
            if (r.user != ANY_USER) mLastActivity = r.queuedAt;
            mUsers.notifyAll();
        }
        if (in) wakeActiveRows();
        return in;
    }

    private void wakeActiveRows() {
        JpegRows rows = mActiveRows;
        if (rows != null) rows.wake();
    }

    /** One request to the VM, with its answer once done. */
    static final class Request extends Scheduler.Job {
        final int op, a, b;
        int c, d, e; // thumbnail format in c, region width, height and encoded sample in c, d, e
        volatile byte[] file; // dropped with its budget once the VM's big lane replies
        // user (Scheduler.Job): the Android user whose image this is. Answers are cached per user (ResultCache).
        private boolean mInVm; // counted in Decoder.mInVm while a lane thread has it
        private int mSentTo = -1; // the VM start it was last sent to, -1 while never sent
        private long mFirstQueuedAt; // when it was first queued: a small-lane request goes on to the big lane
        private boolean mCounted; // counted in the run's images
        private boolean mOverlap; // another request was in the VM with it
        private String mRunBefore = "[]"; // the users whose images its VM start held when it was sent
        volatile boolean vmDown; // the VM went down (ended on its own, or stopped answering) during it: no strike
        Object cacheKey; // the operation and input under this request's decode identity
        String digestHex;
        volatile boolean bigLane; // the small lane sent it on: it goes to the big lane
        private boolean mOnward; // with mUsers: counted in mOnward until it is on the big lane's queue or ended
        final int len;
        private long mInput; // budget held for the file, given back once the reply begins or the request ends
        // A large regular file streamed to the VM instead of file, and its SHA-256 read beforehand. Closed when the
        // request is done.
        StreamedSource source;
        byte[] digest;
        volatile byte[] sentDigest;
        volatile int status = UNAVAILABLE;
        volatile GuestLink.Answer answer;
        // The answer's pixels' budget (Charge), this request's reference to it: the waiting caller's once the request
        // returns to it (takeCharge), given back here when the caller gave up.
        private Charge mCharge;
        volatile boolean died; // a worker died, or the link broke, on this file
        volatile JpegRows rows; // OP_JPEG_ROWS: its rows, handed to the caller while this request runs or parks
        boolean turnParked; // set only when this turn parked in rows, cleared on serve and end

        Request(int op, int a, int b, byte[] file, int len, long reserved, String lane, boolean userWaiting,
                long deadline) {
            super(lane, userWaiting, deadline);
            this.user = NO_USER; // set by whoever makes it: a request of no known user is refused
            this.op = op;
            this.a = a;
            this.b = b;
            this.file = file;
            this.len = len;
            this.mInput = reserved;
        }

        /** The VM start it was last sent to, -1 while never sent. */
        int sentTo() {
            return mSentTo;
        }

        /** Sets whose image this is (Scheduler.Job.user) and returns the request. */
        Request forUser(int owner) {
            user = owner;
            return this;
        }

        /** Marks it shared, not per-user content (Scheduler.Job.shared), and returns the request. */
        Request sharedImage() {
            shared = true;
            return this;
        }

        /**
         * The reference to the answer's pixels' budget, taken once: the caller keeps it with the pixels (a handle) or
         * gives it back (Charge.release). Null when the answer has no pixels charged.
         */
        synchronized Charge takeCharge() {
            Charge c = mCharge;
            mCharge = null;
            return c;
        }

        /** Gives back this request's reference to the answer's pixels' budget, if it still has one. */
        void releaseCharge() {
            Charge c = takeCharge();
            if (c != null) c.release();
        }

        synchronized void setCharge(Charge c) {
            if (mCharge != null) mCharge.release();
            mCharge = c;
        }

        synchronized Charge charge() {
            return mCharge;
        }

        /** The budget held for the input, taken once: the caller gives it back. */
        synchronized long takeInput() {
            long n = mInput;
            mInput = 0;
            return n;
        }

        @Override
        void run() {
            // The work is done by Decoder.loop, which knows the VM.
        }
    }

    /**
     * Runs the request and returns it with its status: a VM status for a clean answer, UNAVAILABLE or NO_ROOM.
     * Blocks the calling thread until done or until the request's deadline. The request's reserved budget is given
     * back here or by the worker thread, exactly once.
     */
    private boolean submit(Request r) {
        boolean transferred = false;
        try {
            if (r.user == NO_USER || r.user < ANY_USER) {
                // Whose image this is was not said: never cached, never sent to the VM.
                Log.w(TAG, "request with no owner user refused");
                return false;
            }
            LifecycleFaults.at("request-prepare");
            if (r.op != GuestLink.OP_PING && r.op != GuestLink.OP_HOOK) {
                byte[] d = r.source != null ? r.digest : ResultCache.digest(r.file, r.len);
                r.cacheKey = ResultCache.key(d, r.op, r.a, r.b, r.c, r.d, r.e, r.user);
                r.digestHex = hex(d);
                ResultCache.Hit hit = mCache.get(r.cacheKey);
                if (hit != null) {
                    // The cached pixels' own charge, one more reference for this caller: never charged twice. The request
                    // holds it before anything else happens.
                    r.setCharge(hit.charge);
                    r.answer = hit.answer;
                    r.status = hit.answer.status;
                    return false;
                }
                if (poisoned(r)) {
                    // It brought the VM down a short while ago: "unavailable" at once, nothing sent.
                    return false;
                }
            }
            // Animations always take the big lane (the small lane answers them BIG_LANE).
            boolean small = mVm.lanes() && r.op != GuestLink.OP_PING && r.op != GuestLink.OP_HOOK
                    && r.op != GuestLink.OP_FRAMES && r.op != GuestLink.OP_JPEG_ROWS && r.source == null
                    && r.len <= GuestLink.SMALL_INPUT_BYTES;
            transferred = offer(small ? mSmall : mScheduler, r);
            if (!transferred) {
                return false;
            }
            return transferred;
        } catch (Throwable failure) {
            if (!transferred) r.releaseCharge();
            throw failure;
        } finally {
            if (!transferred) {
                try {
                    try { closeSource(r); } finally { releaseInput(r); }
                } catch (Throwable cleanupFailure) {
                    r.releaseCharge();
                    throw cleanupFailure;
                }
            }
        }
    }

    boolean submitForTest(Request request) {
        if (mThreaded) throw new IllegalStateException("manual submission on threaded decoder");
        return submit(request);
    }

    Request run(Request r) {
        if (!submit(r)) return r;
        boolean done = false;
        try {
            done = r.await(mClock);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            done = !r.abandon(); // done just now: its answer is this caller's all the same
        }
        if (done) return r;
        // Given up: the caller gets UNAVAILABLE and nothing it could read half written. The worker thread may still
        // finish the request, its answer is cached then (settle), and it gives back the request's charge.
        synchronized (mUsers) {
            leftTurn(r);
            mUsers.notifyAll();
        }
        Request late = new Request(r.op, r.a, r.b, null, r.len, 0, r.lane, r.userWaiting, r.deadline);
        late.user = r.user;
        late.shared = r.shared;
        return late;
    }

    // When the VM is done with a request, whether its caller still waits or not: a late answer is cached, so the next
    // request for the file finds it instead of doing the work again. A streamed file is cached only when what was sent
    // is what was hashed before: a file that changed in between gets its answer, never under the old content's key.
    // A failure is counted where it belongs: a worker that died on the file is a strike against the file (twice is a
    // cached INVALID), a VM that went down during it says nothing sure about the file and only refuses the image for
    // POISON_MILLIS (poison), never for longer.
    private void settle(Request r) {
        if (r.cacheKey == null) return;
        boolean sameFile = r.source == null || java.util.Arrays.equals(r.digest, r.sentDigest);
        // A stream's rows are never kept, only a verdict on its file.
        if (r.answer != null && r.status != UNAVAILABLE && sameFile && !(r.rows != null && r.status == GuestLink.OK)) {
            LifecycleFaults.at("cache");
            mCache.put(r.cacheKey, r.answer, r.charge());
        } else if (r.died && sameFile) {
            if (r.vmDown) poison(r); else strike(r);
        }
    }

    private void strike(Request r) {
        int n;
        String k = r.user + ":" + r.digestHex;
        synchronized (mStrikes) {
            n = mStrikes.getOrDefault(k, 0) + 1;
            mStrikes.put(k, n);
        }
        if (n >= STRIKES) {
            // Twice now: not bad luck but the file. Answered INVALID and remembered.
            GuestLink.Answer a = new GuestLink.Answer();
            a.status = GuestLink.INVALID;
            mCache.put(r.cacheKey, a, null);
            r.answer = a;
            r.status = GuestLink.INVALID;
        }
    }

    // The VM went down during this request: alone in the VM, its image is refused at once from now on, for
    // POISON_MILLIS. With other requests in the VM it counts once, and a second such end makes it so.
    private void poison(Request r) {
        long now = mClock.now();
        long[] e;
        synchronized (mPoison) {
            LinkedHashMap<String, long[]> own = mPoison.computeIfAbsent(r.user, u ->
                    new LinkedHashMap<String, long[]>(16, 0.75f, true) {
                        @Override
                        protected boolean removeEldestEntry(Map.Entry<String, long[]> eldest) {
                            return size() > POISON_PER_USER;
                        }
                    });
            final String key = r.digestHex;
            e = own.get(key);
            if (e == null || e[1] <= now) {
                e = new long[] {0, 0, 0};
                own.put(key, e);
            }
            e[0] += r.mOverlap ? 1 : 2;
            e[1] = now + POISON_MILLIS; // [2]: whether a refusal was logged
        }
        Log.w(TAG_USERS, "the VM went down during a request of user " + r.user + " in VM start " + r.mSentTo
                + (e[0] >= 2 ? ": the image is refused at once for " + POISON_MILLIS / 60000 + " min"
                        : ", other requests were in the VM: counted once"));
    }

    // Whether this user's image brought the VM down lately.
    private boolean poisoned(Request request) {
        long now = mClock.now();
        boolean first;
        synchronized (mPoison) {
            LinkedHashMap<String, long[]> own = mPoison.get(request.user);
            final String key = request.digestHex;
            long[] e = own != null ? own.get(key) : null;
            if (e == null) return false;
            if (e[1] <= now) {
                own.remove(key);
                return false;
            }
            if (e[0] < 2) return false;
            first = e[2] == 0;
            e[2] = 1;
        }
        if (first) Log.i(TAG_USERS, "an image of user " + request.user + " refused at once: it brought the VM down");
        return true;
    }

    // A lane's thread. It never ends: anything that fails while it takes, runs or ends a request (out of memory
    // included) is logged and it takes the next.
    private static final class Lane {
        Worker worker;
        long retryAt;
    }

    private void loop(Scheduler queue, boolean small) {
        Lane lane = mLanes[small ? 1 : 0];
        for (;;) cycle(queue, small, lane, true);
    }

    /** The exact worker cycle, driven by persistent host threads without blocking on an empty queue. */
    void stepForTest(boolean small) {
        if (mThreaded) throw new IllegalStateException("manual step on threaded decoder");
        cycle(small ? mSmall : mScheduler, small, mLanes[small ? 1 : 0], false);
    }

    private void cycle(Scheduler queue, boolean small, Lane lane, boolean blocking) {
        try {
            long left = lane.retryAt - mClock.now();
            if (left > 0) {
                if (blocking) Thread.sleep(Math.min(left, LOOK_AGAIN_MILLIS));
                return;
            }
            if (lane.worker == null) {
                LifecycleFaults.at("worker-allocate");
                Runnable initial = sWorkerForTest;
                if (initial != null) initial.run();
                lane.worker = new Worker(blocking);
            }
            serve(queue, small, lane.worker);
        } catch (Throwable failure) {
            lane.retryAt = mClock.now() + LOOK_AGAIN_MILLIS;
            try { Log.e(TAG, "lane cycle failed, it goes on", failure); } catch (Throwable ignored) {}
            if (blocking) try { Thread.sleep(LOOK_AGAIN_MILLIS); } catch (InterruptedException ignored) {}
        }
    }

    // Allocated once per lane. The queue assigns the request before removing it from its own custody.
    private static final class Worker implements java.util.function.Consumer<Scheduler.Job> {
        Request request;
        final Attempt attempt = new Attempt();
        final boolean blocking;
        Worker(boolean blocking) { this.blocking = blocking; }

        @Override public void accept(Scheduler.Job job) {
            request = (Request) job;
        }
    }

    // One request of a lane: claimed before dequeue, run and ended, including failure inside take.
    private void serve(Scheduler queue, boolean small, Worker worker) {
        long started = 0;
        try {
            Request r = take(queue, worker);
            if (r == null) return;
            r.turnParked = false;
            started = mClock.now();
            if (r.deadline > started && !r.abandoned() && (r.rows == null || !r.rows.isClosing())) {
                handle(r, small, worker.attempt);
            }
        } catch (InterruptedException e) {
            Log.e(TAG, (small ? "small" : "big") + " lane interrupted, it goes on");
        } catch (Throwable t) {
            Request r = worker.request;
            if (r == null) throw t;
            if (r != null) {
                r.status = UNAVAILABLE;
                r.answer = null;
                r.bigLane = false;
            }
            Log.e(TAG, "request failed", t);
        } finally {
            try {
                if (worker.request != null) end(worker.request, started, small);
            } finally {
                worker.request = null;
            }
        }
    }

    /**
     * The request leaves the VM: counted out (done), sent on to the big lane, or settled and answered. Each step runs
     * whatever the one before did, so a failure in any of them (the cache's own memory, say) never keeps the input,
     * the reply's pixels or the source, and the caller is always told. Caching is a bonus: a failed insertion only
     * costs the next caller a second decode.
     */
    private void end(Request r, long started, boolean small) {
        try {
            if (sTimingLog) {
                Log.i(TAG_TIMING, (small ? "small" : "big") + " caller " + r.lane + " op " + r.op + " urgent "
                        + r.userWaiting + " bytes " + r.len + " wait " + (started - r.queuedAt) + " ms vm "
                        + (mClock.now() - started) + " ms status " + r.status + (r.bigLane ? " to big lane" : ""));
            }
        } catch (Throwable t) {
            // a log line is no reason to keep anything
        }
        try {
            done(r, started);
        } catch (Throwable t) {
            // the caller is told all the same, below
        }
        try {
            if (r.bigLane && !r.abandoned()) {
                // The small lane found it too large: on to the big lane, input and all, still waited on.
                r.bigLane = false;
                boolean onward = false;
                try {
                    LifecycleFaults.at("onward");
                    onward = offer(mScheduler, r);
                } catch (Throwable t) {
                    // The small worker still holds the request. Cleanup below also covers failed diagnostic allocation.
                }
                if (onward) return;
                r.status = UNAVAILABLE;
                r.answer = null;
            }
        } finally {
            synchronized (mUsers) {
                if (r.mOnward) {
                    r.mOnward = false;
                    mOnward--;
                }
            }
        }
        synchronized (mUsers) {
            leftTurn(r);
        }
        if (r.turnParked) {
            r.turnParked = false;
            // Hand cleanup custody to PARKED once the lane and mUsers are clear: false falls through to full end.
            if (r.rows != null && r.rows.confirmParked()) return;
        }
        try {
            if (r.source != null) r.sentDigest = r.source.sentDigest();
            settle(r);
        } catch (Throwable t) {
            Log.e(TAG, "a request's answer was not cached", t);
        } finally {
            try {
                closeSource(r);
            } finally {
                try {
                    releaseInput(r);
                } finally {
                    try {
                        GuestLink.Answer a = r.answer;
                        if (a != null && a.reserved > 0) {
                            release(r.lane, a.reserved); // pixels never made a charge
                            a.reserved = 0;
                        }
                    } finally {
                        // The waiting caller takes the request's charge with the request, else it goes back here.
                        try {
                            if (!r.finish()) r.releaseCharge();
                        } finally {
                            if (r.rows != null) r.rows.laneEnded();
                        }
                    }
                }
            }
        }
    }

    /** The request's input is no longer needed: its budget goes back and the bytes may be collected. */
    private void releaseInput(Request r) {
        long input = r.takeInput();
        r.file = null;
        release(r.lane, input);
    }

    void dumpLifecycle(java.io.PrintWriter out) {
        long now = mClock.now();
        out.println(mVm.diagnostics(now));
        out.println(mRetry.diagnostics(now));
    }

    private void handle(Request r, boolean small, Attempt attempt) {
        mLaneLock[small ? 1 : 0].lock();
        try {
            handleLocked(r, small, attempt);
        } finally {
            mLaneLock[small ? 1 : 0].unlock();
        }
    }

    /**
     * Whether the VM still answers on the other lane: then a deadline missed on this lane means a slow VM, not a
     * broken one. An idle other lane is pinged on its own connection, a busy one counts when it heard from the VM in
     * the last 10 s.
     */
    private boolean otherLaneAlive(boolean small, int generation) {
        if (!mVm.lanes()) return false;
        int other = small ? 0 : 1;
        if (mLaneLock[other].tryLock()) {
            try {
                long deadline = mClock.now() + 3000;
                return mVm.probe(!small, generation, deadline);
            } catch (IOException e) {
                return false;
            } finally {
                mLaneLock[other].unlock();
            }
        }
        synchronized (mLastHeard) {
            return mHeardGeneration[other] == generation && mClock.now() - mLastHeard[other] < 10000;
        }
    }

    private void handleLocked(Request r, boolean small, Attempt acquisition) {
        if (mVm.heldDown()) {
            // A test holds the VM down (debuggable builds only): it stays stopped, every request is unavailable and
            // nothing is decoded anywhere else. No backoff, so it comes back as soon as the hold ends.
            mVm.stop();
            return;
        }
        long now = mClock.now();
        if (!mVm.isRunning() && !mRetry.mayStart(mVm.generation(), now)) return;
        for (int attempt = 0; ; attempt++) {
            Connection connection;
            boolean up = mVm.isRunning();
            try {
                connection = mVm.link(small, mClock.now() + LINK_BUDGET_MILLIS, acquisition);
            } catch (Throwable failure) {
                if (acquisition.started) mRetry.started(acquisition.generation, mVm.generation());
                mRetry.failed(acquisition.generation, mVm.generation(), mClock.now());
                if (failure instanceof Error) throw (Error) failure;
                Log.w(TAG, "VM not available");
                return;
            }
            if (acquisition.started) mRetry.started(connection.generation, mVm.generation());
            GuestLink link = connection.link;
            java.util.function.Consumer<GuestLink> linked = sLinkedForTest;
            if (linked != null) linked.accept(link);
            int generation = connection.generation;
            java.util.function.BiConsumer<Integer, Integer> watch = sSentForTest;
            LifecycleFaults.at("bind");
            if (!bind(r, generation, up)) {
                // A VM start that held another user's image: refused here, whatever the queue did, and that VM goes.
                r.status = UNAVAILABLE;
                recover(generation);
                return;
            }
            r.mSentTo = generation;
            if (watch != null) watch.accept(generation, r.shared ? ANY_USER : r.user);
            java.util.function.BiConsumer<Integer, Request> all = sAllSentForTest;
            if (all != null) all.accept(generation, r);
            // The call's budget starts once the link is up: a slow VM start never eats into the decode's time.
            long budget = mClock.now() + CALL_BUDGET_MILLIS;
            boolean reused = connection.reused;
            // The big lane's reply ends the input's use for one-shot requests. A small-lane reply may send the
            // request on, and OP_JPEG_ROWS may resume after a park, so their input stays until the request ends.
            link.setBudget(this, r.lane, small || r.op == GuestLink.OP_JPEG_ROWS ? null : () -> releaseInput(r));
            try {
                LifecycleFaults.at("send");
                GuestLink.Answer a = call(link, r, budget);
                // The reply's pixels are charged to the request's lane until their last reference goes. The link
                // handed their reservation over with the answer: it becomes the request's charge, or goes back here
                // whatever fails on the way.
                long reserved = a.reserved;
                a.reserved = 0;
                if (reserved > 0) {
                    try {
                        Runnable fault = sChargeForTest;
                        if (fault != null) fault.run();
                        LifecycleFaults.at("reply-charge");
                        r.setCharge(new Charge(this, r.lane, reserved));
                    } catch (Throwable t) {
                        release(r.lane, reserved);
                        throw t;
                    }
                }
                mRetry.answered(generation, mVm.generation());
                synchronized (mLastHeard) {
                    mLastHeard[small ? 1 : 0] = mClock.now();
                    mHeardGeneration[small ? 1 : 0] = generation;
                }
                if (a.status == GuestLink.BIG_LANE) {
                    // Too large for the small lane, decided in the VM. Not an answer: the big lane gets it.
                    if (!small) throw new GuestLink.ProtocolException("BIG_LANE from the big lane");
                    if (r.source != null) r.source.rewind();
                    r.bigLane = true;
                    return;
                }
                if (a.status == GuestLink.INTERNAL || a.status == GuestLink.BUSY) {
                    // A worker died: no verdict on the file, not cached, counted towards a strike. The VM stopped the
                    // worker for a reason outside the file (BUSY): just try later, no strike. The service had no
                    // memory for the pixels: try again shortly, no strike.
                    r.status = a.noBudget ? NO_ROOM : UNAVAILABLE;
                    r.died = a.status == GuestLink.INTERNAL && !a.noBudget;
                    return;
                }
                r.answer = a;
                r.status = a.status;
                if (a.rows && !rows(r, link)) mVm.dropLink(small, connection);
                return;
            } catch (GuestLink.SourceFailedException e) {
                // The caller's file failed while it was sent (it shrank or stalled). The connection is gone, the VM
                // is fine and the file gets no strike: the next request connects again.
                Log.w(TAG, "source failed while sending: " + e.getMessage());
                r.status = UNAVAILABLE;
                return;
            } catch (GuestLink.HostFailureException e) {
                // This service failed (its own heap), not the VM and not the file: the connection is gone, nothing
                // else changes.
                Log.w(TAG, "service failed during the call: " + e.getMessage());
                mVm.dropLink(small, connection);
                r.status = UNAVAILABLE;
                return;
            } catch (IOException e) {
                if (link.closedAtEntry()) {
                    // The guest never received this image. An old closed link cannot blame it for a real end.
                    mVm.dropLink(small, connection);
                    r.status = UNAVAILABLE;
                    return;
                }
                if (!link.timedOut() && mVm.endedOnItsOwn(generation, END_WAIT_MILLIS)) {
                    // The VM itself ended (a crash, a kernel panic) while it had this request: no answer, and the
                    // file counts against itself (settle, poison).
                    Log.w(TAG, "VM ended on its own during a request: " + e.getMessage());
                    r.status = UNAVAILABLE;
                    r.died = link.sentInput() && r.op != GuestLink.OP_PING && r.op != GuestLink.OP_HOOK;
                    r.vmDown = r.died;
                    recover(generation);
                    return;
                }
                if (mVm.generation() != generation || !mVm.isRunning()) {
                    // Another request stopped the VM meanwhile: this one only lost its connection. No strike.
                    r.status = UNAVAILABLE;
                    return;
                }
                if (link.timedOut() && otherLaneAlive(small, generation)) {
                    // Past the deadline while the other lane still answers: the VM is slow, not broken. This
                    // connection goes (the broker sees it closed when its worker is done), the VM stays, no strike.
                    Log.w(TAG, "VM slow on this lane, the other lane answers: " + e.getMessage());
                    mVm.dropLink(small, connection);
                    r.status = UNAVAILABLE;
                    return;
                }
                if (attempt == 0 && reused && !link.replied() && !link.timedOut()) {
                    // A connection kept from earlier that died meanwhile, before it said anything: connect again
                    // once before calling the VM broken.
                    Log.i(TAG, "kept VM connection was dead, connecting again: " + e.getMessage());
                    mVm.dropLink(small, connection);
                    if (r.source != null) r.source.rewind();
                    continue;
                }
                // Silent past the budget, or a reply that broke the protocol, on a fresh connection: the link and
                // the VM are not trusted any more. The request is unavailable, never cached as a verdict on the
                // file, unless the same file does it again. A worker cannot cause this: the broker checks
                // everything a worker sends.
                Log.w(TAG, "VM link broken: " + e.getMessage());
                r.status = UNAVAILABLE;
                r.died = link.sentInput() && r.op != GuestLink.OP_PING && r.op != GuestLink.OP_HOOK;
                r.vmDown = r.died;
                recover(generation);
                return;
            }
        }
    }

    // OP_JPEG_ROWS after its header: on the first turn the stream's stripe on the lane's charge and the waiting caller
    // handed the stream at once, then the lane held while the stream is read. A worker's verdict after the header
    // ends the request as that verdict. True when the link is in step again.
    private boolean rows(Request r, GuestLink link) throws IOException {
        boolean first = r.rows == null;
        if (first && !reserve(r.lane, JpegRows.STRIPE_BYTES, FOR_REPLY)) {
            r.status = NO_ROOM;
            link.close();
            return false;
        }
        if (first) {
            r.rows = new JpegRows(this, r, r.a, r.b, r.deadline, mClock);
            r.setCharge(new Charge(this, r.lane, JpegRows.STRIPE_BYTES));
        }
        JpegRows.Turn turn;
        if (!r.rows.attach(link, r.c)) {
            turn = JpegRows.Turn.ENDED;
        } else if (first && !r.finish()) {
            r.rows.abortOnLane();
            turn = JpegRows.Turn.ENDED;
        } else {
            mActiveRows = r.rows;
            try {
                turn = r.rows.await();
            } finally {
                mActiveRows = null;
            }
        }
        int verdict = r.rows.verdict();
        if (turn == JpegRows.Turn.DONE && verdict >= 0) {
            GuestLink.Answer a = new GuestLink.Answer();
            a.status = verdict;
            r.answer = verdict == GuestLink.INVALID ? a : null;
            r.status = verdict == GuestLink.INVALID ? GuestLink.INVALID : UNAVAILABLE;
            r.died = verdict == GuestLink.INTERNAL;
        }
        if (turn == JpegRows.Turn.DONE) return true;
        if (turn == JpegRows.Turn.PARKED) r.turnParked = true;
        link.close();
        return false;
    }

    @Override
    public boolean wanted() {
        if (mScheduler.size() > 0) return true;
        int vmUser;
        boolean vmHeld;
        synchronized (mUsers) {
            vmUser = mVmUser;
            vmHeld = mVmHeld;
        }
        if (!vmHeld) return false;
        long now = mClock.now();
        for (Scheduler.Job j : mSmall.queued()) {
            if (j.user != ANY_USER && j.user != vmUser && j.deadline > now) return true;
        }
        return false;
    }

    @Override
    public boolean restarting() {
        return mRestart;
    }

    @Override
    public boolean resume(Request r, int firstRow) {
        if (r.source != null) r.source.rewind();
        r.c = firstRow;
        r.seq = 0;
        r.status = UNAVAILABLE;
        r.answer = null;
        return offer(mScheduler, r);
    }

    @Override
    public void endParked(Request r) {
        try {
            closeSource(r);
        } finally {
            releaseInput(r);
        }
    }

    /** As run, for a request admitted to its lane (admit): a stream keeps the admission until it ends. */
    Request runAdmitted(Request r) {
        Request done = null;
        try {
            done = run(r);
            return done;
        } finally {
            if (done == null || done.rows == null || !done.rows.keepLane(() -> leave(r.lane))) leave(r.lane);
        }
    }

    // --- One user in the VM -----------------------------------------------------------------------------------------

    private static final String SWITCH = "switch";
    private static final String SHARED = "switch for shared images";
    private static final String EARLY = "early switch";
    private static final String CLEAN = "clean restart";
    private static final String RECYCLE = "recycle restart";
    private static final String EXPORT = "export restart";
    // How long an export run whose work is done waits for another copy of the same owner (an app's next clean copy
    // usually follows within a few tens of milliseconds) before it ends, unless a shared image a user waits on is queued.
    static final long EXPORT_LINGER_MILLIS = 300;
    // SystemUI's on-screen images come before clean copies (the launcher's and the system server's, export domains):
    // a copy waits while shared images a user waits on are queued, or went into the VM less than this long ago...
    static final long EXPORT_PAUSE_MILLIS = 3000;
    // ...but never longer than this from its first queue, so copies are never starved.
    static final long EXPORT_HOLD_CAP_MILLIS = 4000;
    // A background clean copy (no caller waits for it) settles briefly before claiming or switching the VM, so a
    // direct shared decode of the same notification arrives first, and yields while shared work is recent.
    static final long EXPORT_BACKGROUND_SETTLE_MILLIS = 500;
    static final long EXPORT_BACKGROUND_PAUSE_MILLIS = IDLE_SWITCH_MILLIS;

    /**
     * Per-user content of this user follows soon: Files or the photo picker opened a view of it. When the run may not
     * take it, and no other user waits on a request, the switch starts now instead of at the first thumbnail, and
     * the VM starts again at once. Otherwise the user's browsing begins here: other users' shared images wait for a
     * pause. At most once per EARLY_SWITCH_GAP_MILLIS.
     */
    void prepare(int user) {
        if (user < 0) return;
        synchronized (mUsers) {
            long now = mClock.now();
            if (runOnly(user) && (!mVmHeld || mVmUser == user)) {
                mVmUser = user; // kept for this user: other users' shared images wait while it browses
                mLastUserWork = now;
                return;
            }
            if (mRestart || mTurn || now - mLastEarly < EARLY_SWITCH_GAP_MILLIS || othersWaiting(user, now)) return;
            mLastEarly = now;
            startRestart(user, EARLY, "Files or the photo picker of user " + user + " opened", now);
            mUsers.notifyAll();
        }
    }

    /**
     * The next request this lane may hand to the VM, waiting for one (mayRun). A request whose deadline passed is
     * handed out too, of any user: it is answered "unavailable" and never runs. A restart waits here until the
     * requests in the VM are done, then one lane thread stops the VM.
     */
    private Request take(Scheduler queue, Worker worker) throws InterruptedException {
        for (;;) {
            int from = ANY_USER;
            int to = ANY_USER;
            int generation = 0;
            long waitForEnd = 0;
            String kind = "";
            String held = "";
            synchronized (mUsers) {
                final long now = mClock.now();
                Scheduler.Job expired = queue.pollExpired(now, worker);
                if (expired != null) return (Request) expired;
                if (mTurn && mTurnMembers.isEmpty()) mTurn = false;
                if (!mRestart && !mTurn) decide(now);
                if (!mRestart) {
                    final long ownFirst = ownFirstSeq(now);
                    final boolean browsing = mVmUser != ANY_USER
                            && (ownFirst != Long.MAX_VALUE || now - mLastUserWork < HOLD_PAUSE_MILLIS);
                    if (!mTurn) sharedAfterHold(now, browsing, ownFirst);
                    Scheduler.Job j = mRestart ? null
                            : queue.poll(x -> mayRun((Request) x, now, browsing, ownFirst), worker);
                    if (j != null) {
                        Request r = (Request) j;
                        java.util.function.Consumer<Request> fault = sDequeuedForTest;
                        if (fault != null) fault.accept(r);
                        LifecycleFaults.at("dequeue");
                        LifecycleFaults.at("take-account");
                        took(r, now);
                        return r;
                    }
                    if (!mRestart && !idleRestart(now)) {
                        if (!worker.blocking) return null;
                    mUsers.wait(LOOK_AGAIN_MILLIS);
                        continue;
                    }
                }
                if (mInVm > 0 || mSwitching) {
                    if (!worker.blocking) return null;
                    mUsers.wait(LOOK_AGAIN_MILLIS);
                    continue;
                }
                generation = mVm.generation();
                waitForEnd = mVm.retryWait(generation, now);
                if (waitForEnd == 0) {
                // Nothing in the VM now: one lane claims the next attempt for this generation.
                from = mVmUser;
                to = mRestartTo;
                kind = mRestartKind;
                held = mRunUsers.toString();
                mSwitching = true;
                }
            }
            if (waitForEnd > 0) {
                if (!worker.blocking) return null;
                mVm.awaitEnd(generation, Math.min(waitForEnd, LOOK_AGAIN_MILLIS));
                continue;
            }
            long stopStarted = mClock.now();
            boolean wasRunning = false;
            boolean stoppedOk = false;
            try {
                wasRunning = mVm.isRunning();
                mVm.stop(generation);
                stoppedOk = true;
            } catch (Throwable failure) {
                // The generation keeps one paced retry, including after its last caller abandoned the switch.
            } finally {
                if (!stoppedOk) {
                    // The stop failed: the restart stays decided, so the run takes nothing until a later try stopped
                    // the VM, and the next try may start.
                    synchronized (mUsers) {
                        mSwitching = false;
                        mUsers.notifyAll();
                    }
                }
            }
            if (!stoppedOk) {
                if (!worker.blocking) return null;
                continue;
            }
            long stopped = mClock.now();
            synchronized (mUsers) {
                mVmUser = to;
                mVmHeld = false;
                mRunServedAt = -1;
                mRunUsers.clear();
                mRunImages = 0;
                mRunSince = stopped;
                mRestart = false;
                mSwitching = false;
                mTurn = mTurnPending && !mTurnMembers.isEmpty();
                mTurnPending = false;
                if (kind == SWITCH || kind == SHARED) mSwitches++;
                if (kind == EARLY) mEarly++;
                if (kind == CLEAN) mCleans++;
                if (kind == RECYCLE) mRecycles++;
                if (kind != SWITCH && kind != SHARED) mLastIdleRestart = stopped;
                mLastUserWork = stopped;
                mUsers.notifyAll();
            }
            String how = wasRunning ? "VM stopped in " + (stopped - stopStarted) + " ms" : "the VM was not running";
            if (kind == SWITCH || kind == SHARED) {
                Log.i(TAG_USERS, "user " + from + " out of the VM, " + how + ", next start for "
                        + (kind == SHARED ? "shared images" : "user " + to));
            } else {
                Log.i(TAG_USERS, kind + ": run of users " + held + " ended, " + how
                        + (to != ANY_USER ? ", next start for user " + to : ""));
            }
            // Nobody waits on the next start: it begins now, so the next request finds the VM up. A switch's start
            // comes with the request that waits for it.
            if (kind == EARLY || (kind != SWITCH && kind != SHARED && wasRunning)) warmUp();
        }
    }

    // With mUsers held: r is handed to the VM.
    private void took(Request r, long now) {
        if (r.user != ANY_USER) {
            mLastActivity = now;
            mRunUsers.add(r.user);
            if (!r.mCounted) {
                r.mCounted = true;
                mRunImages++;
            }
            if (!r.shared) {
                if (!mVmHeld) { // the run held no per-user content yet
                    mVmUser = r.user;
                    mVmHeld = true;
                }
                mLastUserWork = now;
                mInVmPerUser++;
            } else {
                mLastSharedWork = now;
            }
        }
        r.mInVm = true;
        mInVm++;
    }

    // With mUsers held: whether per-user content of this user may go into the run: one that took no image of another
    // user, and holds per-user content of this user or none yet. A run kept for a user (a switch or an early switch
    // for it, its hint) stays so while that user browses, unless a request another user waits on claims it (decide).
    private boolean fits(int user, long now) {
        if (!runOnly(user)) return false;
        if (mVmUser == ANY_USER || mVmUser == user) return true;
        return !mVmHeld && !keptFor(now);
    }

    // With mUsers held: whether the run took no image of a user other than this one.
    private boolean runOnly(int user) {
        for (int u : mRunUsers) if (u != user) return false;
        return true;
    }

    // With mUsers held: whether the run is kept for its user, who has not had per-user content in it yet.
    private boolean keptFor(long now) {
        return !mVmHeld && mVmUser != ANY_USER && now - mLastUserWork < HOLD_PAUSE_MILLIS;
    }

    // With mUsers held: whether the run's user browses: its per-user requests are in the VM or queued, or ended less
    // than HOLD_PAUSE_MILLIS ago.
    // With mUsers held: the order (seq) of the oldest per-user request of the run's user that is not answered yet: 0
    // while one is in the VM, Long.MAX_VALUE when there is none.
    private long ownFirstSeq(long now) {
        if (mVmUser == ANY_USER) return Long.MAX_VALUE;
        if (mInVmPerUser > 0) return 0;
        long first = Long.MAX_VALUE;
        for (Scheduler queue : new Scheduler[] {mScheduler, mSmall}) {
            for (Scheduler.Job j : queue.queued()) {
                if (!j.shared && j.user == mVmUser && j.deadline > now) first = Math.min(first, j.seq);
            }
        }
        return first;
    }

    // With mUsers held: work of no user and per-user content that fits the run. A shared image of the run's user goes
    // into it. One of another user never goes into a run that took per-user content: it waits out its hold, then the
    // run ends first (sharedAfterHold). Into a run that took none yet it may go, but it would make the run unfit for
    // the next per-user request, so it waits while the run's user browses. The hold (holdEnded): always behind every
    // per-user request of that user that came before it, so a request that waited for a switch is answered by the
    // run it switched to. Then until the user pauses, for at most HOLD_MAX_MILLIS from when the run first answered
    // its user, so a fresh run is not made unfit at once by an image that waited during the restart. Never longer
    // than HOLD_LIMIT_MILLIS from its first queue. During a turn only the turn's requests go.
    private boolean mayRun(Request r, long now, boolean browsing, long ownFirst) {
        if (r.user == ANY_USER) return true;
        if (mTurn && !inTurn(r)) return false;
        if (!r.shared) return fits(r.user, now) && (mVmUser == r.user || !exportWaits(r, now));
        if (mVmUser == ANY_USER || r.user == mVmUser) return true;
        if (mVmHeld) return false;
        if (mRunUsers.contains(r.user)) return true;
        return holdEnded(r, now, browsing, ownFirst);
    }

    // With mUsers held: whether a shared image of another user than the run's waited out its hold (mayRun).
    private boolean holdEnded(Scheduler.Job r, long now, boolean browsing, long ownFirst) {
        if (now - ((Request) r).mFirstQueuedAt >= HOLD_LIMIT_MILLIS) return true;
        if (ownFirst < r.seq) return false;
        if (!browsing) return true;
        return mRunServedAt >= 0 && now - Math.max(((Request) r).mFirstQueuedAt, mRunServedAt) >= HOLD_MAX_MILLIS;
    }

    /**
     * With mUsers held, no restart and no turn under way: when the run took per-user content of a user and a shared
     * image of another user waited out its hold, the run ends once the requests in it are done, and the shared images
     * queued by then (at most TURN_REQUESTS, the oldest first) get the fresh run before anything else.
     */
    private void sharedAfterHold(long now, boolean browsing, long ownFirst) {
        if (!mVmHeld) return;
        java.util.ArrayList<Scheduler.Job> shared = new java.util.ArrayList<>();
        Scheduler.Job due = null;
        for (Scheduler queue : new Scheduler[] {mScheduler, mSmall}) {
            for (Scheduler.Job j : queue.queued()) {
                if (!j.shared || j.user == ANY_USER || j.deadline <= now) continue;
                shared.add(j);
                if (j.user != mVmUser && holdEnded(j, now, browsing, ownFirst)
                        && (due == null || j.seq < due.seq)) {
                    due = j;
                }
            }
        }
        if (due == null) return;
        startRestart(ANY_USER, due.user, SHARED, "a shared image held past its wait, the run holds per-user content"
                + " of user " + mVmUser, now);
        planTurn(due, shared);
    }

    // With mUsers held: the requests of the next turn, begun once the restart decided now is done: the one it is for,
    // and of the others the oldest, TURN_REQUESTS in all.
    private void planTurn(Scheduler.Job trigger, java.util.List<Scheduler.Job> others) {
        others.sort((x, y) -> Long.compare(x.seq, y.seq));
        mTurnMembers.clear();
        mTurnMembers.add(trigger);
        for (int i = 0; i < others.size() && mTurnMembers.size() < TURN_REQUESTS; i++) {
            mTurnMembers.add(others.get(i));
        }
        mTurnPending = true;
    }

    // With mUsers held: whether the request is one of the turn's.
    private boolean inTurn(Scheduler.Job j) {
        return mTurnMembers.contains(j);
    }

    // With mUsers held: a request ended (not sent on to the big lane): it leaves the turn. Allocates nothing.
    private void leftTurn(Request r) {
        if (mTurnMembers.remove(r) && mTurnMembers.isEmpty() && !mTurnPending) mTurn = false;
    }

    // With mUsers held: whether another user than this one has a queued per-user request it waits on.
    private boolean othersWaiting(int user, long now) {
        for (Scheduler queue : new Scheduler[] {mScheduler, mSmall}) {
            for (Scheduler.Job j : queue.queued()) {
                if (!j.shared && j.userWaiting && j.user != ANY_USER && j.user != user && j.deadline > now) {
                    return true;
                }
            }
        }
        return mInVmPerUser > 0 && mVmUser != user;
    }

    /**
     * With mUsers held: whether the run ends for per-user content, and for whose. While the run holds no user's
     * per-user content it is claimed without a restart by the user of the oldest request the user waits on, else of
     * the oldest request (once the user the run is kept for paused), when the run took no image of another user.
     * Then the oldest per-user request a user waits on decides: when the run may not take it, the switch is at once.
     * Background work the run may not take waits until the run's user is idle (when no request waits on the run), or
     * until it waited BACKGROUND_SWITCH_MILLIS: then it gets a turn (backgroundTurn), before requests users wait on,
     * at most one such turn per BACKGROUND_SWITCH_MILLIS.
     */
    private void decide(long now) {
        Scheduler.Job oldestUrgent = null;
        Scheduler.Job oldest = null;
        Scheduler.Job oldestOther = null;
        Scheduler.Job oldestOtherBackground = null;
        boolean mine = false;
        for (Scheduler queue : new Scheduler[] {mScheduler, mSmall}) {
            for (Scheduler.Job j : queue.queued()) {
                if (j.shared || j.user == ANY_USER || j.deadline <= now) continue;
                final boolean waitExport = exportWaits(j, now);
                if (!waitExport) {
                    if (j.userWaiting && (oldestUrgent == null || j.seq < oldestUrgent.seq)) oldestUrgent = j;
                    if (oldest == null || j.seq < oldest.seq) oldest = j;
                }
                if (fits(j.user, now)) {
                    if (mVmUser == j.user || !waitExport) mine = true;
                    continue;
                }
                if (!waitExport && (oldestOther == null || j.seq < oldestOther.seq)) oldestOther = j;
                if (!j.userWaiting && (oldestOtherBackground == null || j.seq < oldestOtherBackground.seq)) {
                    oldestOtherBackground = j;
                }
            }
        }
        if (!mVmHeld) {
            // No per-user content in the run yet: claimed without a restart, by a request a user waits on at once,
            // by background work once the user it is kept for paused.
            Scheduler.Job first = oldestUrgent != null ? oldestUrgent : oldest;
            if (first != null && runOnly(first.user) && (first.userWaiting || fits(first.user, now))) {
                mVmUser = first.user;
                return;
            }
        }
        if (aged(oldestOtherBackground, now)) {
            // Before any request a user waits on, whether it fits or switches: so requests users wait on, of one
            // user or several, can never keep it out for good.
            backgroundTurn(oldestOtherBackground, now);
            return;
        }
        if (oldestUrgent != null) {
            if (!fits(oldestUrgent.user, now)) {
                startRestart(oldestUrgent.user, SWITCH, "a request the user waits on", now);
            }
            return;
        }
        if (oldestOther == null) return;
        final long lastWork = Math.max(mLastUserWork, mLastSharedWork);
        if (!mine && mInVm == 0 && !sharedWaiting(now) && now - lastWork >= IDLE_SWITCH_MILLIS) {
            startRestart(oldestOther.user, SWITCH, "background work, the VM's user idle", now);
        }
    }

    /**
     * With mUsers held: whether an export domain's request (a clean copy of an app's file, its owner above
     * Owners.SYSTEM_OWN) lets SystemUI's shared images go first: an urgent copy waits up to EXPORT_HOLD_CAP_MILLIS
     * while shared work is queued or within EXPORT_PAUSE_MILLIS, and a background copy settles briefly
     * (EXPORT_BACKGROUND_SETTLE_MILLIS) and yields while shared work is queued or within
     * EXPORT_BACKGROUND_PAUSE_MILLIS, up to BACKGROUND_SWITCH_MILLIS. A user's own per-user content still switches
     * at once.
     */
    private boolean exportWaits(Scheduler.Job j, long now) {
        if (j.user <= Owners.SYSTEM_OWN) {
            return false;
        }
        final long queuedFor = now - ((Request) j).mFirstQueuedAt;
        if (!j.userWaiting) {
            if (queuedFor >= BACKGROUND_SWITCH_MILLIS) return false;
            if (queuedFor < EXPORT_BACKGROUND_SETTLE_MILLIS) return true;
        } else if (queuedFor >= EXPORT_HOLD_CAP_MILLIS) {
            return false;
        }
        final long pause = j.userWaiting ? EXPORT_PAUSE_MILLIS : EXPORT_BACKGROUND_PAUSE_MILLIS;
        if (mLastSharedWork >= 0 && now - mLastSharedWork < pause) return true;
        for (Scheduler queue : new Scheduler[] {mScheduler, mSmall}) {
            for (Scheduler.Job q : queue.queued()) {
                if (q.shared && q.userWaiting && q.user != ANY_USER && q.deadline > now
                        && (!mVmHeld || q.user == mVmUser)) {
                    return true;
                }
            }
        }
        return false;
    }

    // With mUsers held: whether a shared image a user waits on is queued.
    private boolean sharedWaiting(long now) {
        for (Scheduler queue : new Scheduler[] {mScheduler, mSmall}) {
            for (Scheduler.Job q : queue.queued()) {
                if (q.shared && q.userWaiting && q.user != ANY_USER && q.deadline > now) return true;
            }
        }
        return false;
    }

    // With mUsers held: whether a request of this user is queued.
    private boolean queuedOf(int user, long now) {
        for (Scheduler queue : new Scheduler[] {mScheduler, mSmall}) {
            for (Scheduler.Job q : queue.queued()) {
                if (q.user == user && q.deadline > now) return true;
            }
        }
        return false;
    }

    // With mUsers held: whether work the run may not take waited BACKGROUND_SWITCH_MILLIS, and the last turn for such
    // work was at least that long ago.
    private boolean aged(Scheduler.Job other, long now) {
        return other != null && now - ((Request) other).mFirstQueuedAt >= BACKGROUND_SWITCH_MILLIS
                && now - mLastBackgroundTurn >= BACKGROUND_SWITCH_MILLIS;
    }

    /**
     * With mUsers held: aged work of another user gets a turn: the run ends once the requests in it are done, and
     * that user's requests queued by then (at most TURN_REQUESTS, the oldest first) go into the fresh run before
     * anything else, also before requests a user waits on. Then the usual order holds again.
     */
    private void backgroundTurn(Scheduler.Job other, long now) {
        java.util.ArrayList<Scheduler.Job> own = new java.util.ArrayList<>();
        for (Scheduler queue : new Scheduler[] {mScheduler, mSmall}) {
            for (Scheduler.Job j : queue.queued()) {
                if (j.user == other.user && j.deadline > now) own.add(j);
            }
        }
        own.remove(other);
        mLastBackgroundTurn = now;
        startRestart(other.user, SWITCH, "background work that waited " + (now - ((Request) other).mFirstQueuedAt)
                + " ms", now);
        planTurn(other, own);
    }

    /**
     * With mUsers held and nothing to take: at an idle moment (no request for IDLE_RESTART_MILLIS, none queued, none
     * in the VM), a run that took images of two users restarts, and so does an old one or one that took many images.
     * At most once per Limits.idleRestartGapMillis. True when a restart was decided.
     */
    private boolean idleRestart(long now) {
        // An export domain's run (clean copies of one app's files) ends as soon as its work is done, so the next run
        // is nobody's and shared images claim it without a hold. A copy of the same owner that follows at once still
        // joins it (EXPORT_LINGER_MILLIS), unless shared images a user waits on are queued.
        if (mInVm == 0 && mOnward == 0 && !mTurn && mVmHeld && mVmUser > Owners.SYSTEM_OWN
                && !queuedOf(mVmUser, now)
                && (now - mLastUserWork >= EXPORT_LINGER_MILLIS || sharedWaiting(now))) {
            startRestart(ANY_USER, EXPORT, "the export run of " + mVmUser + " has done its work", now);
            return true;
        }
        Limits limits = sLimits;
        if (mInVm > 0 || mTurn || now - mLastActivity < IDLE_RESTART_MILLIS
                || now - mLastIdleRestart < limits.idleRestartGapMillis()) {
            return false;
        }
        boolean mixed = mRunUsers.size() > 1 || (mVmUser != ANY_USER && !runOnly(mVmUser));
        boolean old = mRunImages > 0 && (mRunImages >= limits.recycleImages()
                || now - mRunSince >= limits.recycleAgeMillis());
        if (!mixed && !old) return false;
        for (Scheduler queue : new Scheduler[] {mScheduler, mSmall}) {
            for (Scheduler.Job j : queue.queued()) {
                if (j.user != ANY_USER) return false;
            }
        }
        if (mixed) {
            startRestart(ANY_USER, CLEAN, "the run took images of users " + mRunUsers, now);
        } else {
            startRestart(ANY_USER, RECYCLE, "the run is " + (now - mRunSince) / 1000 + " s old with " + mRunImages
                    + " images", now);
        }
        mLastIdleRestart = now; // a restart that stays undone (requests came) is not tried again at once
        return true;
    }

    // With mUsers held.
    private void startRestart(int to, String kind, String why, long now) {
        startRestart(to, to, kind, why, now);
    }

    // With mUsers held. for: the user the restart is for, in the log (a shared image's user, the next run being
    // nobody's).
    private void startRestart(int to, int forUser, String kind, String why, long now) {
        mRestart = true;
        wakeActiveRows();
        mVm.switching(mVm.generation());
        mRestartTo = to;
        mRestartKind = kind;
        if (kind == SWITCH || kind == SHARED || kind == EARLY) mSwitchStarted = now;
        mTurnPending = false; // a turn is planned with its restart, after this call
        mTurnMembers.clear();
        if (kind == SWITCH || kind == SHARED) {
            Log.i(TAG_USERS, "switch from user " + mVmUser + " to user " + forUser + " for " + why
                    + (mVmUser == forUser ? ", the run took another user's image" : "") + ", " + mInVm + " in the VM");
        } else {
            Log.i(TAG_USERS, kind + " for " + why + ", " + mInVm + " in the VM");
        }
    }

    /**
     * Where a request meets the VM, on both lanes, before anything of it is sent: per-user content only goes into a VM
     * start that got no image of another user, and the start is bound to the first user whose per-user content it
     * gets. A bound start takes no image of another user any more, shared ones included. What a start got is kept
     * until the next start, so the rule covers the whole life of every request sent to it, whichever lane sends first
     * and however long its reply takes. False refuses the request.
     */
    private boolean bind(Request r, int generation, boolean up) {
        if (r.user == ANY_USER) return true; // no user's image: any VM start
        synchronized (mUsers) {
            if (generation < mBoundGeneration) return false;
            if (mBoundGeneration != generation) {
                if (mBoundGeneration >= 0 && mBoundUser != ANY_USER) {
                    Log.i(TAG_USERS, "VM start " + mBoundGeneration + " of user " + mBoundUser + " ended, "
                            + mBoundRequests + " requests");
                }
                mBoundGeneration = generation;
                mBoundUser = ANY_USER;
                mBoundUsers.clear();
                mInFlight.clear();
                mBoundRequests = 0;
            }
            r.mRunBefore = mBoundUsers.toString();
            if (r.shared && mBoundUser != ANY_USER && mBoundUser != r.user) {
                Log.e(TAG_USERS, "refused: a shared image of user " + r.user + " in VM start " + generation
                        + ", which took per-user content of user " + mBoundUser);
                return false;
            }
            if (!r.shared) {
                for (int u : mBoundUsers) {
                    if (u == r.user) continue;
                    Log.e(TAG_USERS, "refused: a request of user " + r.user + " in VM start " + generation
                            + ", which took an image of user " + u);
                    return false;
                }
                if (mBoundUser == ANY_USER) {
                    mBoundUser = r.user;
                    Log.i(TAG_USERS, "VM start " + generation + " holds user " + r.user
                            + (mSwitchStarted >= 0 && !mRestart
                                    ? ", " + (mClock.now() - mSwitchStarted) + " ms after the switch began" : "")
                            + (up ? ", the VM was up" : ", the VM started for it"));
                }
            }
            mBoundUsers.add(r.user);
            for (Request x : mInFlight) {
                if (x == r) continue;
                x.mOverlap = true;
                r.mOverlap = true;
            }
            if (!mInFlight.contains(r)) mInFlight.add(r); // a second attempt is the same request
            return true;
        }
    }

    // A request a lane thread took is done: it no longer counts as in the VM.
    // A request a lane thread took is done: it no longer counts as in the VM. The counts change first, and the lines
    // logged after cannot keep them.
    private void done(Request r, long started) {
        synchronized (mUsers) {
            boolean wasInVm = r.mInVm;
            mInFlight.remove(r);
            if (r.bigLane && !r.mOnward) {
                r.mOnward = true;
                mOnward++;
            }
            if (r.mInVm) {
                r.mInVm = false;
                mInVm--;
                if (!r.shared && r.user != ANY_USER) mInVmPerUser--;
            }
            long now = mClock.now();
            if (r.user != ANY_USER) {
                if (mBoundGeneration == mVm.generation()) mBoundRequests++;
                mLastActivity = now;
            }
            boolean firstAnswer = !r.shared && r.user != ANY_USER && r.user == mBoundUser
                    && mBoundGeneration == mVm.generation() && mSwitchStarted >= 0 && !mRestart && r.user == mVmUser
                    && r.answer != null;
            long sinceSwitch = now - mSwitchStarted;
            if (firstAnswer) mSwitchStarted = -1;
            if (!r.shared && r.user != ANY_USER && r.user == mVmUser) {
                mLastUserWork = now;
                if (mRunServedAt < 0 && r.answer != null && !r.bigLane) mRunServedAt = mLastUserWork;
            } else if (r.shared && r.user != ANY_USER) {
                mLastSharedWork = now;
            }
            mUsers.notifyAll();
            try {
                if (firstAnswer) {
                    Log.i(TAG_USERS, "VM start " + mBoundGeneration + " of user " + r.user + ": first answer "
                            + sinceSwitch + " ms after the switch began");
                }
                // One line per request, when it ends: not when the small lane sends it on to the big lane
                // (bigLane), which is no answer to its caller. Total: from the first queue to the answer, both
                // lanes.
                if (sUserLog && r.user != ANY_USER && wasInVm && !r.bigLane) {
                    Log.i(TAG_USERS, "request of user " + r.user + (r.shared ? " shared" : " per-user")
                            + (r.mSentTo >= 0 ? " in VM start " + r.mSentTo
                            : " not sent") + ", " + (r.userWaiting ? "urgent" : "background") + ", waited "
                            + (started - r.queuedAt) + " ms, vm " + (now - started) + " ms, status " + r.status
                            + ", total " + (now - r.mFirstQueuedAt) + " ms, run had users " + r.mRunBefore
                            + ", lane " + r.lane);
                }
            } catch (Throwable t) {
                // a log line is no reason to keep anything
            }
        }
    }

    private static GuestLink.Answer call(GuestLink link, Request r, long budget) throws IOException {
        if (r.source != null) return link.call(r.op, r.a, r.b, r.c, r.d, r.e, r.source, budget);
        switch (r.op) {
            case GuestLink.OP_PING: return link.ping(budget);
            case GuestLink.OP_PROBE: return link.probe(r.file, r.len, budget);
            case GuestLink.OP_JPEG_ROWS:
            case GuestLink.OP_THUMBNAIL:
                return link.call(r.op, r.a, r.b, r.c, r.d, r.e, GuestLink.source(r.file, r.len), budget);
            case GuestLink.OP_FRAMES: return link.frames(r.file, r.len, r.a, r.b, r.c, r.d, r.e, budget);
            case GuestLink.OP_GAINMAP: return link.gainmap(r.file, r.len, r.a, r.b, budget);
            case GuestLink.OP_GAIN_REGION:
                return link.gainRegion(r.file, r.len, r.a, r.b, r.c, r.d, r.e & 0xffff, budget);
            case GuestLink.OP_REGION:
                return r.source != null ? link.region(r.source, r.a, r.b, r.c, r.d, r.e & 0xffff, r.e >>> 16, budget)
                                        : link.region(r.file, r.len, r.a, r.b, r.c, r.d, r.e & 0xffff, r.e >>> 16, budget);
            case GuestLink.OP_HOOK:
                // Test builds: a hook with input (the leak scan) gets its bytes, as a decode does.
                return r.file != null && r.len > 0 ? link.hook(r.a, r.file, r.len, budget) : link.hook(r.a, budget);
            default: throw new IllegalArgumentException("op");
        }
    }

    private static void closeSource(Request r) {
        if (r.source == null) return;
        try {
            r.source.close();
        } catch (IOException ignored) {
            // closed already
        }
    }

    private void recover(int generation) {
        try { mVm.stop(generation); }
        finally { mRetry.failed(generation, mVm.generation(), mClock.now()); }
    }

    private static String hex(byte[] b) {
        StringBuilder s = new StringBuilder(b.length * 2);
        for (byte x : b) s.append(Character.forDigit((x >> 4) & 15, 16)).append(Character.forDigit(x & 15, 16));
        return s.toString();
    }
}
