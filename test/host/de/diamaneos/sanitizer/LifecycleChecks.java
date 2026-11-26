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

import static de.diamaneos.sanitizer.HostChecks.check;
import android.os.ParcelFileDescriptor;
import android.system.virtualmachine.VirtualMachine;
import java.util.*;
import java.util.concurrent.*;

/** A seeded walk of the real generation, reader, scheduler and worker transitions, with an independent trace oracle. */
final class LifecycleChecks {
    static final String[] POINTS = {
        "read-setup", "read-caller", "read-caller-installed", "read-lane", "read-lane-installed", "read-rollback", "read-submit", "read-publish", "read-cleanup", "read-waiter",
        "request-prepare", "queue-admit", "queue-snapshot", "worker-allocate", "dequeue", "take-account",
        "bind", "send", "source-close", "reply-charge", "onward", "cache", "ledger-cleanup",
        "vm-create", "callback-install", "vm-run", "vm-observe", "vm-connect", "link-wrap", "link-ping",
        "vm-stop", "start-log", "vm-close", "link-close", "callback-submit", "callback-log",
        "platform-before-create", "platform-after-create", "platform-after-cid", "platform-after-register",
        "platform-before-child", "platform-after-child", "platform-after-start", "platform-stop"
    };
    static final int MAX_ROUNDS = 800;
    static final long RECOVERY_BOUND_MS = Decoder.BACKOFF_MAX + VmRuns.RETRY_MAX + 4000;
    static long worstCompletionMs, worstRecoveryMs;
    static final ThreadLocal<Trial> CURRENT = new ThreadLocal<>();
    static final class Injected extends OutOfMemoryError {
        Injected(String point) { super("lifecycle fault at " + point); }
    }
    static final class PlatformFailure extends IllegalStateException {
        PlatformFailure(String point) { super("platform fault at " + point); }
    }
    static final class Task {
        final Trial trial;
        final boolean small;
        final CountDownLatch done = new CountDownLatch(1);
        Task(Trial trial, boolean small) { this.trial = trial; this.small = small; }
    }
    static final class Lanes implements AutoCloseable {
        final BlockingQueue<Task>[] work;
        final Thread[] threads = new Thread[2];
        volatile Throwable died;
        @SuppressWarnings("unchecked") Lanes() {
            work = new BlockingQueue[] {new LinkedBlockingQueue<>(), new LinkedBlockingQueue<>()};
            for (int i = 0; i < 2; i++) {
                final int lane = i;
                threads[i] = new Thread(() -> {
                    try {
                        for (;;) {
                            Task task = work[lane].take();
                            CURRENT.set(task.trial);
                            android.os.SystemClock.modelTime.set(task.trial.now);
                            try { task.trial.decoder.stepForTest(task.small); }
                            finally {
                                CURRENT.remove(); android.os.SystemClock.modelTime.remove(); task.done.countDown();
                            }
                        }
                    } catch (InterruptedException expected) {
                    } catch (Throwable failure) { died = failure; }
                }, "lifecycle-model-" + i);
                threads[i].setDaemon(true);
                threads[i].start();
            }
        }
        Task send(Trial trial, boolean small) throws Exception {
            Task task = new Task(trial, small);
            work[small ? 1 : 0].put(task);
            return task;
        }
        void await(Task task) throws Exception {
            if (!task.done.await(2, TimeUnit.SECONDS)) throw new AssertionError("model lane stalled or died " + died);
            if (died != null || !threads[0].isAlive() || !threads[1].isAlive()) throw new AssertionError("lane died", died);
        }
        void step(Trial trial, boolean small) throws Exception { await(send(trial, small)); }
        public void close() throws Exception {
            for (Thread thread : threads) thread.interrupt();
            for (Thread thread : threads) thread.join(1000);
        }
    }
    static final class Completion {
        int accepted, claimed, finished;
        long queuedAt;
        boolean returned;
        byte[] input;
        final Set<Platform> endpoints = java.util.Collections.newSetFromMap(new IdentityHashMap<>());
    }
    static final class Content {
        final Set<Integer> all = new HashSet<>();
        int personal = Decoder.ANY_USER;
    }
    static final class Event {
        final Platform platform;
        final Runnable task;
        final int reason;
        final long due;
        Event(Platform platform, Runnable task, int reason, long due) {
            this.platform = platform; this.task = task; this.reason = reason; this.due = due;
        }
    }
    static final class Source implements Decoder.StreamedSource {
        final Trial trial;
        final byte[] bytes, digest;
        int at;
        final java.util.concurrent.atomic.AtomicInteger closes = new java.util.concurrent.atomic.AtomicInteger();
        boolean closed;
        Source(Trial trial, byte[] bytes) {
            this.trial = trial; this.bytes = bytes; digest = ResultCache.digest(bytes, bytes.length);
            trial.sources.add(this);
        }
        public long length() { return bytes.length; }
        public void readFully(byte[] b, int off, int n, long deadline) {
            System.arraycopy(bytes, at, b, off, n); at += n;
        }
        public void rewind() { at = 0; }
        public byte[] sentDigest() { return at == bytes.length ? digest : null; }
        public void close() { closes.incrementAndGet(); closed = true; trial.fault("source-close"); }
    }
    static final class WireEndpoint {
        final Trial trial;
        final Platform platform;
        final java.io.ByteArrayOutputStream bytes = new java.io.ByteArrayOutputStream();
        int consumed;
        WireEndpoint(Trial trial, Platform platform) { this.trial = trial; this.platform = platform; }
        void write(byte[] data, int off, int count) {
            bytes.write(data, off, count);
            byte[] wire = bytes.toByteArray();
            while (wire.length - consumed >= GuestLink.HEADER_BYTES) {
                java.nio.ByteBuffer header = java.nio.ByteBuffer.wrap(wire, consumed, GuestLink.HEADER_BYTES)
                        .order(java.nio.ByteOrder.LITTLE_ENDIAN);
                int magic = header.getInt(), op = header.getInt(), a = header.getInt(), b = header.getInt(), n = header.getInt();
                if (magic != GuestLink.REQUEST_MAGIC || n < 0 || n > GuestLink.MAX_INPUT_BYTES) {
                    trial.fail("invalid wire request framing"); return;
                }
                if (wire.length - consumed - GuestLink.HEADER_BYTES < n) return;
                if (op != GuestLink.OP_PING) {
                    byte[] input = Arrays.copyOfRange(wire, consumed + GuestLink.HEADER_BYTES,
                            consumed + GuestLink.HEADER_BYTES + n);
                    trial.wireSent(platform, op, a, b, input);
                }
                consumed += GuestLink.HEADER_BYTES + n;
            }
        }
    }
    static final class Trial {
        final long[] now = {100000};
        final int first, second, variant;
        final boolean[] fired = new boolean[2];
        final Map<Scheduler.Job, Completion> jobs = new IdentityHashMap<>();
        final Map<Scheduler.Job, Scheduler> queued = new IdentityHashMap<>();
        final Map<Integer, Content> content = new HashMap<>();
        final Map<Platform, Content> wireContent = new IdentityHashMap<>();
        final List<Source> sources = new ArrayList<>();
        final List<java.util.concurrent.atomic.AtomicInteger> readerCloses = new ArrayList<>();
        final List<Platform> platforms = new ArrayList<>();
        final List<ParcelFileDescriptor> descriptors = new ArrayList<>();
        final ArrayDeque<Event> events = new ArrayDeque<>();
        final Reads reads = new Reads(task -> { try { task.run(); } catch (Throwable readerFault) {} });
        final GuestVm guest;
        final Decoder decoder;
        Platform delivering;
        int reason;
        int preStartFailures = 2, readerFailures = 2;
        boolean eventChanged;
        String violation;
        long seed;
        long lastFaultAt = -1;
        int closes, rounds;
        CountDownLatch bigRead, releaseBig;
        boolean blockConsumed;
        Trial(int first, int second, int variant, long seed) {
            this.first = first; this.second = second; this.variant = variant; this.seed = seed;
            guest = new GuestVm(new android.content.Context(), null, null, 1, false, () -> {
                if (!platforms.isEmpty()) {
                    Platform old = platforms.get(platforms.size() - 1);
                    if (old.ran && !old.observedExit) fail("new instance before observed old guest exit");
                }
                Platform platform = new Platform(this);
                platforms.add(platform);
                return platform;
            }, task -> {
                Platform platform = delivering;
                int why = reason;
                if (variant >= 5 && why <= 0) { task.run(); return; }
                long due = now[0];
                if (platform != null && why > 0 && !eventChanged) {
                    eventChanged = true;
                    if (variant == 1) due += 400;
                    if (variant == 2) return;
                    if (variant == 3) events.add(new Event(platform, task, why, due + 900));
                }
                events.add(new Event(platform, task, why, due));
            });
            decoder = new Decoder(guest, () -> now[0], false);
        }
        void fail(String message) { if (violation == null) violation = message; }
        void fault(String point) {
            boolean selected = false;
            if (first >= 0 && !fired[0] && POINTS[first].equals(point)) { fired[0] = true; selected = true; }
            else if (second >= 0 && !fired[1] && POINTS[second].equals(point)) { fired[1] = true; selected = true; }
            if (selected) {
                lastFaultAt = now[0];
                if (point.startsWith("platform-")) throw new PlatformFailure(point);
                throw new Injected(point);
            }
            if (point.equals("read-lane-installed") && readerFailures > 0) {
                readerFailures--;
                throw new Injected("partial reader setup control");
            }
        }
        Completion record(Scheduler.Job job) {
            Completion completion = jobs.computeIfAbsent(job, ignored -> new Completion());
            if (completion.input == null && job instanceof Decoder.Request) {
                Decoder.Request request = (Decoder.Request) job;
                if (request.file != null) completion.input = Arrays.copyOf(request.file, request.len);
            }
            return completion;
        }
        void wireSent(Platform endpoint, int op, int a, int b, byte[] input) {
            Decoder.Request found = null;
            for (Map.Entry<Scheduler.Job, Completion> entry : jobs.entrySet()) {
                Decoder.Request request = (Decoder.Request) entry.getKey();
                if (Arrays.equals(entry.getValue().input, input) && request.op == op && request.a == a && request.b == b) {
                    if (found != null && found != request) { fail("ambiguous wire fixture identity"); return; }
                    found = request;
                }
            }
            if (found == null) { fail("wire input has no independently registered request"); return; }
            record(found).endpoints.add(endpoint);
            Content trace = wireContent.computeIfAbsent(endpoint, ignored -> new Content());
            if (found.user == Decoder.ANY_USER) return;
            if (trace.personal != Decoder.ANY_USER && trace.personal != found.user) fail("wire delivered another user's image after private bytes");
            if (!found.shared) {
                for (int user : trace.all) if (user != found.user) fail("wire delivered private bytes after another user's image");
                trace.personal = found.user;
            }
            trace.all.add(found.user);
        }
        void sent(int generation, Decoder.Request request) {
            if (request.user == Decoder.ANY_USER) return;
            Content trace = content.computeIfAbsent(generation, ignored -> new Content());
            if (trace.personal != Decoder.ANY_USER && trace.personal != request.user) fail("another user after per-user bytes");
            if (!request.shared) {
                for (int user : trace.all) if (user != request.user) fail("per-user bytes after another user's image");
                trace.personal = request.user;
            }
            trace.all.add(request.user);
        }
        void collect() {
            for (Map.Entry<Scheduler.Job, Completion> entry : jobs.entrySet()) {
                Completion count = entry.getValue();
                if (count.finished > 0 && !count.returned) {
                    count.returned = true;
                    HostChecks.taken((Decoder.Request) entry.getKey());
                }
            }
        }
        void drain() {
            for (Iterator<Event> it = events.iterator(); it.hasNext();) {
                Event event = it.next();
                if (event.due > now[0]) continue;
                it.remove();
                event.task.run();
            }
        }
        void authorityReturns() {
            if (platforms.isEmpty()) return;
            Platform platform = platforms.get(platforms.size() - 1);
            if (platform.ran && !platform.observedExit && now[0] - platform.began >= 500
                    && (platform.stopRequested || platform.startResultFailed || platform.managementLost)) {
                platform.deliver(1);
            }
        }
        VmRuns guestRuns() {
            try { return (VmRuns) ClaimChecks.field(guest, "mRuns"); }
            catch (Exception impossible) { throw new AssertionError(impossible); }
        }
        void walk(Lanes lanes) throws Exception {
            for (rounds = 0; rounds < MAX_ROUNDS; rounds++) {
                now[0] += 500;
                int user = (rounds & 1) == 0 ? 0 : 10;
                String lane = user + "/model";
                byte[] file = {(byte) rounds, (byte) user, 73, (byte) variant};
                byte[] input = null;
                java.util.concurrent.atomic.AtomicInteger descriptorCloses = new java.util.concurrent.atomic.AtomicInteger();
                readerCloses.add(descriptorCloses);
                try {
                    input = reads.run(user + 10000, lane, () -> file, ignored -> {},
                            () -> { descriptorCloses.incrementAndGet(); closes++; }, 5);
                } catch (Injected expected) {}
                if (input == null) continue;
                Decoder.Request request = new Decoder.Request(GuestLink.OP_THUMBNAIL, 8, 8, input,
                        input.length, input.length, lane, true, now[0] + 4000).forUser(user);
                if ((rounds & 1) != 0) {
                    Source source = new Source(this, input);
                    request.source = source;
                    request.digest = source.digest;
                }
                if (variant == 4 && rounds % 3 != 0) request.sharedImage();
                record(request);
                if (!decoder.reserve(lane, input.length)) throw new AssertionError("model input refused");
                boolean submitted = false;
                try { submitted = decoder.submitForTest(request); }
                catch (Injected expected) { request.status = Decoder.UNAVAILABLE; request.answer = null; }
                if (!submitted) { HostChecks.taken(request); record(request).returned = true; }
                for (int step = 0; submitted && record(request).finished == 0 && step < 180; step++) {
                    seed ^= seed << 13; seed ^= seed >>> 7; seed ^= seed << 17;
                    boolean small = (seed & 1) != 0;
                    lanes.step(this, small);
                    lanes.step(this, !small);
                    drain(); collect();
                    authorityReturns(); drain();
                    now[0] += 25;
                    if (violation != null) break;
                }
                if (submitted && record(request).finished == 0) fail("job did not finish within deadline and pacing bound");
                if (variant == 4 && !platforms.isEmpty() && !eventChanged && request.status == GuestLink.OK) {
                    eventChanged = true;
                    platforms.get(platforms.size() - 1).deliver(-1);
                    drain();
                }
                collect();
                if (allFired() && request.status == GuestLink.OK && !record(request).endpoints.isEmpty() && rounds >= 7) {
                    long recovered = lastFaultAt < 0 ? 0 : now[0] - lastFaultAt;
                    worstRecoveryMs = Math.max(worstRecoveryMs, recovered);
                    if (recovered > RECOVERY_BOUND_MS) fail("useful recovery exceeded the startup cap plus teardown and request bound");
                    break;
                }
                if (violation != null) break;
            }
            if (!allFired()) fail("unreached fault point " + first + "/" + second + " " + Arrays.toString(fired));
            if (rounds >= MAX_ROUNDS) fail("useful recovery exceeded the bounded attempt count");
            // A permanently missing event gates replacement. Cleanup supplies independent authoritative evidence.
            for (int i = 0; i < 8; i++) {
                try { guest.stop(); } catch (IllegalStateException expected) {}
                for (Platform platform : platforms) if (platform.ran && !platform.observedExit) platform.deliver(1);
                now[0] += 2000; drain();
                try { guest.stop(); } catch (IllegalStateException expected) {}
            }
            collect(); decoder.clearCache();
            if (closes != Math.min(rounds + 1, MAX_ROUNDS)) fail("reader descriptor closure count " + closes);
            for (java.util.concurrent.atomic.AtomicInteger count : readerCloses)
                if (count.get() != 1) fail("individual reader descriptor close count " + count.get());
            for (Source source : sources) if (source.closes.get() != 1) fail("individual streamed source close count " + source.closes.get());
            if (!queued.isEmpty()) fail("job still queued");
            if (((Scheduler) ClaimChecks.field(decoder, "mScheduler")).size() != 0
                    || ((Scheduler) ClaimChecks.field(decoder, "mSmall")).size() != 0) fail("queue capacity retained");
            if ((Integer) ClaimChecks.field(decoder, "mInVm") != 0
                    || (Integer) ClaimChecks.field(decoder, "mInVmPerUser") != 0
                    || !((List<?>) ClaimChecks.field(decoder, "mInFlight")).isEmpty()
                    || !((Set<?>) ClaimChecks.field(decoder, "mTurnMembers")).isEmpty()) fail("worker or turn slot retained");
            for (Thread lane : lanes.threads) if (!lane.isAlive()) fail("lane thread retired");
            if (decoder.held() != 0 || reads.held("0/model")[0] != 0) fail("charge or reader slot retained");
            for (Map.Entry<Scheduler.Job, Completion> entry : jobs.entrySet()) {
                Completion c = entry.getValue();
                if (c.accepted != c.claimed || c.finished != (c.accepted > 0 ? 1 : 0)) fail("job lost or completed twice");
                if (decoder.laneHeld(entry.getKey().lane) != 0
                        || (Boolean) ClaimChecks.field(entry.getKey(), "mInVm")) fail("individual job or lane charge retained");
            }
            for (String field : new String[] {"mLanes", "mCallers"}) {
                for (Object value : ((Map<?, ?>) ClaimChecks.field(reads, field)).values()) {
                    int[] counts = (int[]) value;
                    if (counts[0] != 0 || counts[1] != 0) fail("individual reader count retained");
                }
            }
            for (Object lane : (Object[]) ClaimChecks.field(decoder, "mLanes")) {
                Object worker = ClaimChecks.field(lane, "worker");
                if (worker != null && ClaimChecks.field(worker, "request") != null) fail("worker still holds a job");
            }
            for (ParcelFileDescriptor descriptor : descriptors) if (descriptor.closes != 1) fail("descriptor close count " + descriptor.closes);
            for (Platform platform : platforms) {
                for (int i = 1; i < platform.attempts.size(); i++) {
                    if (platform.attempts.get(i) - platform.attempts.get(i - 1) < VmRuns.RETRY_MIN) {
                        fail("two stop entries bypassed the shared generation schedule");
                    }
                }
                if (platform.attempts.size() > (now[0] - platform.began) / VmRuns.RETRY_MIN + 4) fail("busy teardown loop");
            }
            if (violation != null) throw new AssertionError(label() + ": " + violation);
        }
        boolean allFired() { return (first < 0 || fired[0]) && (second < 0 || fired[1]); }
        String label() { return "faults " + (first < 0 ? "none" : POINTS[first]) + "/"
                + (second < 0 ? "none" : POINTS[second]) + " variant " + variant + " round " + rounds; }
    }
    static final class Platform extends VirtualMachine {
        final Trial trial;
        final long began;
        final List<Long> attempts = new ArrayList<>();
        boolean ran, observedExit, stopRequested, startResultFailed, managementLost;
        Platform(Trial trial) {
            this.trial = trial; began = trial.now[0];
            beforeCreate = () -> {
                trial.fault("platform-before-create");
                if (trial.preStartFailures > 0) {
                    trial.preStartFailures--;
                    throw new java.io.IOException("pre-start control");
                }
            };
            afterCreate = () -> trial.fault("platform-after-create");
            afterCid = () -> trial.fault("platform-after-cid");
            afterRegister = () -> trial.fault("platform-after-register");
            beforeChild = () -> trial.fault("platform-before-child");
            afterChild = () -> { ran = true; trial.fault("platform-after-child"); };
            afterStart = () -> {
                ran = true;
                if (trial.variant >= 5 && !trial.eventChanged) {
                    trial.eventChanged = true;
                    deliver(trial.variant == 5 ? -1 : 0);
                    throw new java.io.IOException("callback during start");
                }
                trial.fault("platform-after-start");
            };
            stopAction = () -> { stopRequested = true; attempts.add(trial.now[0]); trial.fault("platform-stop"); };
            connector = port -> {
                byte[] pong = HostChecks.cat(HostChecks.reply(GuestLink.REPLY_MAGIC, 0, 0, 0, 0, 0, 0), HostChecks.end(0));
                byte[] answer = port == GuestLink.SMALL_PORT
                        ? HostChecks.cat(HostChecks.reply(GuestLink.REPLY_MAGIC, GuestLink.BIG_LANE, 0, 0, 0, 0, 0),
                                HostChecks.end(GuestLink.BIG_LANE)) : HostChecks.thumbOk(8, 8);
                byte[][] chunks = new byte[9][]; chunks[0] = pong;
                for (int i = 1; i < chunks.length; i++) chunks[i] = answer;
                ParcelFileDescriptor pfd = new ParcelFileDescriptor(android.system.Os.open(HostChecks.cat(chunks), false));
                trial.descriptors.add(pfd);
                WireEndpoint endpoint = new WireEndpoint(trial, this);
                android.system.Os.file(pfd.getFileDescriptor()).afterWrite = endpoint::write;
                if (port == GuestLink.PORT && trial.bigRead != null && !trial.blockConsumed) {
                    android.system.Os.File file = android.system.Os.file(pfd.getFileDescriptor());
                    file.beforeRead = () -> {
                        if (file.position < pong.length) return;
                        file.beforeRead = null;
                        trial.blockConsumed = true;
                        trial.bigRead.countDown();
                        try {
                            if (!trial.releaseBig.await(2, TimeUnit.SECONDS)) throw new AssertionError("big read not released");
                        } catch (InterruptedException e) { throw new AssertionError(e); }
                    };
                }
                return pfd;
            };
        }
        @Override public void run() throws Exception {
            try { super.run(); }
            catch (Exception | Error failure) { if (ran) startResultFailed = true; throw failure; }
        }
        @Override public void observeExit() { super.observeExit(); if (ran) observedExit = true; }
        @Override public void deliver(int reason) {
            if (reason <= 0) managementLost = true;
            trial.delivering = this; trial.reason = reason;
            try { super.deliver(reason); }
            catch (Injected callbackThreadFailed) {}
            finally { trial.delivering = null; }
        }
    }
    static Decoder.Request request(Trial trial, int user, int nonce) { return request(trial, user, nonce, false); }
    static Decoder.Request request(Trial trial, int user, int nonce, boolean stream) {
        return request(trial, user, nonce, stream, 1000);
    }
    static Decoder.Request request(Trial trial, int user, int nonce, boolean stream, long lifetime) {
        byte[] bytes = {(byte) nonce, 99};
        Decoder.Request request = new Decoder.Request(GuestLink.OP_THUMBNAIL, 8, 8, bytes, bytes.length,
                bytes.length, user + "/persistent", true, trial.now[0] + lifetime).forUser(user);
        if (stream) {
            Source source = new Source(trial, bytes);
            request.source = source; request.digest = source.digest;
        }
        trial.record(request);
        trial.decoder.reserve(request.lane, bytes.length);
        trial.decoder.submitForTest(request);
        return request;
    }
    static void drive(Trial trial, Lanes lanes, int steps) throws Exception {
        for (int i = 0; i < steps; i++) {
            lanes.step(trial, false); lanes.step(trial, true);
            trial.drain(); trial.collect(); trial.now[0] += 25;
        }
    }
    static void overlappingLanes(Lanes lanes, String point) throws Exception {
        int fault = Arrays.asList(POINTS).indexOf(point);
        Trial trial = new Trial(fault, -1, 0, 9);
        trial.preStartFailures = trial.readerFailures = 0;
        trial.bigRead = new CountDownLatch(1); trial.releaseBig = new CountDownLatch(1);
        CURRENT.set(trial); android.os.SystemClock.modelTime.set(trial.now);
        try {
            Decoder.Request big = request(trial, 0, 21, true);
            Task active = lanes.send(trial, false);
            if (!trial.bigRead.await(2, TimeUnit.SECONDS)) throw new AssertionError("big lane never reached its read");
            Decoder.Request small = request(trial, 0, 22);
            lanes.step(trial, true);
            Decoder.Request other = request(trial, 10, 23);
            lanes.step(trial, true);
            check("lifecycle overlap: another user stays gated during " + point,
                    trial.record(big).finished == 0 && other.sentTo() == -1 && trial.platforms.size() == 1
                    && trial.platforms.get(0).attempts.isEmpty(),
                    "big finished " + trial.record(big).finished + ", other start " + other.sentTo()
                    + ", instances " + trial.platforms.size());
            trial.releaseBig.countDown(); lanes.await(active);
            drive(trial, lanes, 90);
            Decoder.Request fresh = request(trial, 10, 24);
            drive(trial, lanes, 90);
            trial.decoder.clearCache();
            Platform firstEndpoint = trial.platforms.get(0);
            boolean newWire = trial.record(other).endpoints.stream().anyMatch(endpoint -> endpoint != firstEndpoint);
            check("lifecycle overlap: another user obtains a fresh OK on a different physical wire endpoint after " + point,
                    other.status == GuestLink.OK && fresh.status == GuestLink.OK && newWire
                    && !trial.record(fresh).endpoints.isEmpty() && firstEndpoint.observedExit,
                    "other status " + other.status + ", fresh " + fresh.status + ", new endpoint " + newWire);
            boolean complete = trial.record(big).finished == 1 && trial.record(small).finished == 1
                    && trial.record(other).finished == 1 && trial.record(fresh).finished == 1 && trial.allFired() && trial.decoder.held() == 0
                    && trial.queued.isEmpty() && trial.violation == null;
            check("lifecycle overlap: both lanes recover and finish exactly once after " + point, complete,
                    "finishes " + trial.record(big).finished + "/" + trial.record(small).finished + "/"
                    + trial.record(other).finished + ", held " + trial.decoder.held() + ", violation " + trial.violation);
            try { trial.guest.stop(); } catch (IllegalStateException expected) {}
            trial.drain(); trial.guest.stop();
        } finally {
            trial.releaseBig.countDown(); CURRENT.remove(); android.os.SystemClock.modelTime.remove();
        }
    }

    static void permanentUnknown(Lanes lanes) throws Exception {
        Trial trial = new Trial(-1, -1, 2, 1);
        trial.preStartFailures = 0;
        CURRENT.set(trial); android.os.SystemClock.modelTime.set(trial.now);
        try {
            Decoder.Request first = request(trial, 0, 1);
            drive(trial, lanes, 4);
            trial.decoder.clearCache();
            trial.platforms.get(0).observeStop = false;
            trial.platforms.get(0).reportEnd = false;
            Decoder.Request waiting = request(trial, 10, 2);
            drive(trial, lanes, 240);
            trial.decoder.clearCache();
            boolean held = first.status == GuestLink.OK && waiting.status == Decoder.UNAVAILABLE
                    && trial.record(waiting).finished == 1 && trial.platforms.size() == 1
                    && !trial.guest.confirmed(1) && trial.decoder.held() == 0 && trial.queued.isEmpty();
            check("lifecycle: a permanently missing end gates new users and bounds caller cleanup", held,
                    "instances " + trial.platforms.size() + ", confirmed " + trial.guest.confirmed(1)
                    + ", input held " + trial.decoder.held() + ", finished " + trial.record(waiting).finished);
            long before = trial.now[0];
            trial.eventChanged = true;
            trial.platforms.get(0).deliver(1); trial.drain();
            Decoder.Request fresh = request(trial, 10, 3);
            drive(trial, lanes, 4);
            trial.decoder.clearCache();
            check("lifecycle: authoritative evidence wakes the held switch without its old startup delay",
                    fresh.status == GuestLink.OK && trial.now[0] - before <= 100 && trial.decoder.held() == 0,
                    "status " + fresh.status + ", virtual ms " + (trial.now[0] - before));
            try { trial.guest.stop(); } catch (IllegalStateException expected) {}
            trial.drain(); trial.guest.stop();
            if (trial.violation != null) throw new AssertionError(trial.violation);
        } finally { CURRENT.remove(); android.os.SystemClock.modelTime.remove(); }
    }

    static void nativeReceiptWithoutCallback(Lanes lanes) throws Exception {
        Trial trial = new Trial(-1, -1, 2, 17);
        trial.preStartFailures = 0;
        CURRENT.set(trial); android.os.SystemClock.modelTime.set(trial.now);
        try {
            Decoder.Request first = request(trial, 0, 5);
            drive(trial, lanes, 4); trial.decoder.clearCache();
            Platform old = trial.platforms.get(0);
            old.observeStop = old.reportEnd = false;
            Decoder.Request waiting = request(trial, 10, 6);
            drive(trial, lanes, 84); trial.decoder.clearCache();
            old.observeExit();
            long before = trial.now[0];
            Decoder.Request fresh = request(trial, 10, 7, false, 5000);
            for (int i = 0; trial.record(fresh).finished == 0 && i < 100; i++) drive(trial, lanes, 1);
            trial.decoder.clearCache();
            check("lifecycle: native exit receipt recovers a lost callback within the paced query bound",
                    first.status == GuestLink.OK && waiting.status == Decoder.UNAVAILABLE
                    && fresh.status == GuestLink.OK && trial.guest.confirmed(1)
                    && trial.now[0] - before <= VmRuns.RETRY_MAX + 100 && trial.events.isEmpty()
                    && trial.record(fresh).endpoints.stream().anyMatch(endpoint -> endpoint != old)
                    && trial.decoder.held() == 0 && trial.violation == null,
                    "status " + fresh.status + ", virtual ms " + (trial.now[0] - before) + ", held " + trial.decoder.held());
            trial.guest.stop(); trial.drain();
        } finally { CURRENT.remove(); android.os.SystemClock.modelTime.remove(); }
    }

    static void run() throws Exception {
        int cases = 0, pairs = 0;
        worstCompletionMs = worstRecoveryMs = 0;
        long began = System.nanoTime();
        GuestLink.sCloseForTest = () -> { Trial t = CURRENT.get(); if (t != null) t.fault("link-close"); };
        LifecycleFaults.sForTest = point -> { Trial trial = CURRENT.get(); if (trial != null) trial.fault(point); };
        Scheduler.sAcceptedForTest = (job, queue) -> {
            Trial t = CURRENT.get(); if (t == null) return;
            if (t.queued.put(job, queue) != null) t.fail("job published twice");
            Completion c = t.record(job);
            if (c.accepted++ == 0) c.queuedAt = t.now[0];
        };
        Scheduler.sClaimedForTest = job -> {
            Trial t = CURRENT.get(); if (t == null) return;
            if (t.queued.remove(job) == null) t.fail("claim without publication");
            t.record(job).claimed++;
        };
        Scheduler.sFinishedForTest = job -> {
            Trial t = CURRENT.get(); if (t == null) return;
            Completion c = t.record(job); c.finished++;
            long age = t.now[0] - c.queuedAt;
            worstCompletionMs = Math.max(worstCompletionMs, age);
            if (age > 4500) t.fail("job custody exceeded its deadline and pacing bound");
        };
        Decoder.sAllSentForTest = (generation, request) -> { Trial t = CURRENT.get(); if (t != null) t.sent(generation, request); };
        int limit = Integer.getInteger("lifecycle.limit", Integer.MAX_VALUE);
        try (Lanes lanes = new Lanes()) {
            permanentUnknown(lanes);
            nativeReceiptWithoutCallback(lanes);
            overlappingLanes(lanes, "onward");
            overlappingLanes(lanes, "reply-charge");
            outer: for (int first = -1; first < POINTS.length; first++) {
                int last = first < 0 ? -1 : POINTS.length - 1;
                for (int second = -1; second <= last; second++) {
                    int variants = second < 0 ? 7 : 1;
                    for (int variant = 0; variant < variants; variant++) {
                        if (cases >= limit) break outer;
                        int mode = second < 0 ? variant : Math.floorMod(first * 7 + second * 3, 7);
                        Trial trial = new Trial(first, second, mode, 0x71ac49L ^ (first + 1L) * 65537 ^ second * 31L ^ variant);
                        CURRENT.set(trial); android.os.SystemClock.modelTime.set(trial.now);
                        try { trial.walk(lanes); }
                        finally { CURRENT.remove(); android.os.SystemClock.modelTime.remove(); }
                        cases++; if (second >= 0) pairs++;
                    }
                }
            }
        } finally {
            LifecycleFaults.sForTest = null;
            GuestLink.sCloseForTest = null;
            Scheduler.sAcceptedForTest = null; Scheduler.sClaimedForTest = null; Scheduler.sFinishedForTest = null;
            Decoder.sAllSentForTest = null;
        }
        int expected = 7 + POINTS.length * (7 + POINTS.length);
        check("lifecycle model: seeded single and paired transition faults preserve every invariant",
                cases == Math.min(limit, expected),
                POINTS.length + " points, " + pairs + " ordered pairs, " + cases + " scenarios, "
                + (System.nanoTime() - began) / 1000000 + " ms, max completion " + worstCompletionMs
                + " virtual ms, max finite-fault recovery " + worstRecoveryMs + " virtual ms");
    }
}
