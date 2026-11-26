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

import android.system.virtualmachine.VirtualMachine;
import java.lang.reflect.Field;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/** The production GuestVm adapter keeps custody until the platform confirms teardown. */
final class GuestVmChecks {
    static void set(Object o, String name, Object value) throws Exception {
        Field f = o.getClass().getDeclaredField(name);
        f.setAccessible(true);
        f.set(o, value);
    }

    static final class Adapter implements Decoder.Vm {
        final GuestVm guest = new GuestVm(new android.content.Context(), null, null, 64L << 20);
        final VmRuns runs;
        final VirtualMachine platform = new VirtualMachine();
        final HostChecks.FakeVm links = new HostChecks.FakeVm();

        Adapter() throws Exception {
            runs = (VmRuns) ClaimChecks.field(guest, "mRuns");
            runs.begin();
            platform.seedRunning();
            platform.setCallback(Runnable::run, (android.system.virtualmachine.VirtualMachineCallback)
                    callbackFactory(guest, 1));
            set(guest, "mVm", platform);
            links.always = HostChecks.thumbOk(8, 8);
        }

        @Override public long retryWait(int generation, long now) { return guest.retryWait(generation, now); }
        @Override public boolean confirmed(int generation) { return runs.confirmed(generation); }
        @Override public void awaitEnd(int generation, long millis) throws InterruptedException {
            runs.awaitEnd(generation, millis);
        }
        @Override public int generation() { return links.generation(); }
        @Override public Decoder.Connection link(boolean small, long deadline) throws java.io.IOException {
            return links.link(small, deadline);
        }
        @Override public void stop() { guest.stop(); links.stop(); links.startedAgain(); }
        @Override public void stop(int generation) { if (generation == generation()) stop(); }
        @Override public boolean isRunning() { return guest.isRunning(); }
        @Override public void dropLink(boolean small, Decoder.Connection c) { links.dropLink(small, c); }
        @Override public boolean lanes() { return false; }
        @Override public String cpus() { return "1"; }
        @Override public String lastError() { return guest.lastError(); }
        @Override public boolean heldDown() { return false; }
        @Override public boolean endedOnItsOwn(int generation, long wait) { return runs.endedOnItsOwn(generation, wait); }
    }

    static void run() throws Exception {
        earlyStartContract();
        managementDeath();
        stopWithoutCallback();
        pacedFailure();
        sharedStopEpisode();
        sharedLinkCloseEpisode();
        retryReference();
        callbackProof();
        stoppedCallbackSurvivesLogging();
        switchFault(false);
        switchFault(true);
    }

    static Object callbackFactory(GuestVm guest, int generation) throws Exception {
        java.lang.reflect.Method f = GuestVm.class.getDeclaredMethod("callbacks", int.class);
        f.setAccessible(true);
        return f.invoke(guest, generation);
    }

    static void earlyStartContract() throws Exception {
        for (int phase = 0; phase < 4; phase++) {
            final int point = phase;
            java.util.concurrent.atomic.AtomicInteger creates = new java.util.concurrent.atomic.AtomicInteger();
            GuestVm guest = new GuestVm(new android.content.Context(), null, null, 1, false, () -> {
                VirtualMachine vm = new VirtualMachine();
                if (creates.getAndIncrement() == 0) {
                    VirtualMachine.Action fault = () -> { throw new java.io.IOException("pre-start phase " + point); };
                    if (point == 0) vm.beforeCreate = fault;
                    if (point == 1) vm.afterCreate = fault;
                    if (point == 2) vm.afterCid = fault;
                    if (point == 3) vm.afterRegister = fault;
                }
                return vm;
            }, Runnable::run);
            java.lang.reflect.Method start = GuestVm.class.getDeclaredMethod("start");
            start.setAccessible(true);
            try { start.invoke(guest); } catch (java.lang.reflect.InvocationTargetException expected) {}
            boolean recovered = false;
            try { start.invoke(guest); recovered = guest.isRunning(); }
            catch (java.lang.reflect.InvocationTargetException expected) {}
            check("startup: pre-start failure " + phase + " permits a fresh instance",
                    recovered && creates.get() == 2, "recovered " + recovered + ", creates " + creates);
            try { guest.stop(); } catch (RuntimeException ignored) {}
        }
    }

    static void managementDeath() throws Exception {
        Adapter vm = new Adapter();
        java.lang.reflect.Method factory = GuestVm.class.getDeclaredMethod("callbacks", int.class);
        factory.setAccessible(true);
        android.system.virtualmachine.VirtualMachineCallback cb =
                (android.system.virtualmachine.VirtualMachineCallback) factory.invoke(vm.guest, 1);
        cb.onStopped(vm.platform, -1);
        check("teardown: Binder death is unknown rather than a confirmed guest exit",
                !vm.runs.confirmed(1), "confirmed " + vm.runs.confirmed(1));
    }

    static void stopWithoutCallback() throws Exception {
        for (boolean observed : new boolean[] {true, false}) {
            VirtualMachine platform = new VirtualMachine();
            platform.afterStart = () -> { throw new java.io.IOException("start result lost after running"); };
            platform.reportEnd = false;
            platform.observeStop = observed;
            GuestVm guest = new GuestVm(new android.content.Context(), null, null, 1, false,
                    () -> platform, Runnable::run);
            java.lang.reflect.Method start = GuestVm.class.getDeclaredMethod("start");
            start.setAccessible(true);
            long[] now = {100000}; android.os.SystemClock.modelTime.set(now);
            try {
                try { start.invoke(guest); } catch (java.lang.reflect.InvocationTargetException expected) {}
                for (int i = 0; i < 3; i++) {
                    try { guest.stop(); } catch (IllegalStateException expected) {}
                    now[0] += 2500;
                }
                VmRuns runs = (VmRuns) ClaimChecks.field(guest, "mRuns");
                check("teardown: native exit receipt and an ambiguous successful stop stay distinct, observed " + observed,
                        observed ? runs.confirmed(1) && ClaimChecks.field(guest, "mVm") == null
                        : !runs.confirmed(1) && ClaimChecks.field(guest, "mVm") == platform,
                        "confirmed " + runs.confirmed(1) + ", retained " + (ClaimChecks.field(guest, "mVm") == platform));
                platform.deliver(1);
                guest.stop();
            } finally { android.os.SystemClock.modelTime.remove(); }
        }
    }

    static void pacedFailure() throws Exception {
        Adapter vm = new Adapter();
        Scheduler.Clock clock = () -> System.nanoTime() / 1000000;
        Decoder d = new Decoder(vm, clock);
        byte[] first = {94, 1};
        d.reserve("0/pace", first.length);
        HostChecks.taken(d.run(new Decoder.Request(GuestLink.OP_THUMBNAIL, 8, 8, first, first.length,
                first.length, "0/pace", true, clock.now() + 1500).forUser(0)));
        CountDownLatch failed = new CountDownLatch(1);
        vm.platform.stopAction = () -> { failed.countDown(); throw new IllegalStateException("persistent stop"); };
        byte[] next = {94, 2};
        d.reserve("10/pace", next.length);
        Thread caller = new Thread(() -> HostChecks.taken(d.run(new Decoder.Request(GuestLink.OP_THUMBNAIL,
                8, 8, next, next.length, next.length, "10/pace", true, clock.now() + 120).forUser(10))));
        caller.start();
        boolean reachedFailure = failed.await(1, TimeUnit.SECONDS);
        caller.join(500);
        Thread.sleep(350);
        int attempts = vm.platform.stops;
        check("teardown: one paced retry remains bounded after its caller leaves",
                reachedFailure && !caller.isAlive() && attempts >= 1 && attempts <= 3 && d.switches() == 0,
                "caller alive " + caller.isAlive() + ", attempts " + attempts + ", switches " + d.switches());
        vm.platform.deliver(1);
        long began = clock.now();
        d.reserve("10/pace", next.length);
        Decoder.Request result = HostChecks.taken(d.run(new Decoder.Request(GuestLink.OP_THUMBNAIL, 8, 8,
                next, next.length, next.length, "10/pace", true, clock.now() + 1500).forUser(10)));
        d.clearCache();
        check("teardown: a real end releases a pending retry promptly",
                result.status == GuestLink.OK && clock.now() - began < 500 && HostChecks.idleHeld(d) == 0,
                "status " + result.status + ", elapsed " + (clock.now() - began) + ", held " + d.held());
    }

    static void sharedStopEpisode() throws Exception {
        Adapter vm = new Adapter();
        vm.platform.stopAction = () -> { throw new IllegalStateException("same-generation stop failure"); };
        for (int i = 0; i < 3; i++) {
            try { if (i == 1) vm.guest.stop(1); else vm.guest.stop(); }
            catch (IllegalStateException expected) {}
        }
        int attempts = vm.platform.stops;
        check("teardown: every stop entry shares one generation retry episode", attempts == 1,
                "immediate platform attempts " + attempts);
        vm.platform.deliver(1);
        vm.guest.stop();
    }

    static void sharedLinkCloseEpisode() throws Exception {
        Adapter vm = new Adapter();
        java.util.concurrent.atomic.AtomicInteger attempts = new java.util.concurrent.atomic.AtomicInteger();
        AtomicBoolean fail = new AtomicBoolean(true);
        GuestLink link = new GuestLink(new GuestLink.Channel() {
            @Override public int read(byte[] b, int o, int n, long deadline) { return 0; }
            @Override public void write(byte[] b, int o, int n, long deadline) {}
            @Override public void close() {
                attempts.incrementAndGet();
                if (fail.get()) throw new OutOfMemoryError("link close before stop");
            }
        }, false);
        ((GuestLink[]) ClaimChecks.field(vm.guest, "mLinks"))[0] = link;
        for (int i = 0; i < 3; i++) try { vm.guest.stop(); } catch (IllegalStateException | OutOfMemoryError expected) {}
        check("teardown: link retirement faults share the same paced episode", attempts.get() == 1,
                "immediate link close attempts " + attempts);
        fail.set(false); vm.platform.deliver(1); vm.guest.stop();
    }

    static void retryReference() throws Exception {
        Adapter vm = new Adapter();
        vm.platform.stopAction = () -> { throw new IllegalStateException("platform stop failed"); };
        boolean failed = false;
        try { vm.guest.stop(); } catch (IllegalStateException e) { failed = true; }
        boolean kept = ClaimChecks.field(vm.guest, "mVm") == vm.platform;
        check("teardown: swallowed close failure retains the platform VM for retry", failed && kept,
                "failed " + failed + ", kept reference " + kept + ", stops " + vm.platform.stops
                + ", closes " + vm.platform.closes);
        vm.platform.stopAction = () -> {};
        Thread.sleep(VmRuns.RETRY_MIN + 5);
        vm.guest.stop();
        check("teardown: a later successful platform stop releases the retained VM",
                ClaimChecks.field(vm.guest, "mVm") == null && !vm.guest.isRunning(), "reference retained "
                + (ClaimChecks.field(vm.guest, "mVm") != null));
    }

    static void callbackProof() throws Exception {
        Adapter vm = new Adapter();
        vm.runs.error(1, "platform error before stopped callback");
        boolean errorOnly = !vm.runs.confirmed(1) && !vm.guest.isRunning();
        vm.platform.stopAction = () -> { throw new IllegalStateException("stop unavailable"); };
        boolean failed = false;
        try { vm.guest.stop(); } catch (IllegalStateException e) { failed = true; }
        check("teardown: an error callback alone cannot confirm termination", errorOnly && failed
                && ClaimChecks.field(vm.guest, "mVm") == vm.platform,
                "error alone unconfirmed " + errorOnly + ", refused stop completion " + failed);
        vm.runs.ended(1, null); // the platform's stopped callback finally arrives
        vm.guest.stop();
        check("teardown: a stopped callback confirms termination despite failed stop calls",
                vm.runs.confirmed(1) && ClaimChecks.field(vm.guest, "mVm") == null,
                "confirmed " + vm.runs.confirmed(1) + ", retained " + (ClaimChecks.field(vm.guest, "mVm") != null));
    }

    static void stoppedCallbackSurvivesLogging() throws Exception {
        Adapter vm = new Adapter();
        java.lang.reflect.Method factory = GuestVm.class.getDeclaredMethod("callbacks", int.class);
        factory.setAccessible(true);
        android.system.virtualmachine.VirtualMachineCallback callback =
                (android.system.virtualmachine.VirtualMachineCallback) factory.invoke(vm.guest, 1);
        AtomicBoolean logged = new AtomicBoolean();
        android.util.Log.sWarnings = (tag, message) -> {
            if (tag.equals("DecoderVm")) {
                logged.set(true);
                throw new OutOfMemoryError("stopped callback logging (injected)");
            }
        };
        boolean fault = false;
        try {
            vm.platform.observeExit();
            callback.onStopped(vm.platform, 1);
        } catch (OutOfMemoryError e) {
            fault = true;
        } finally {
            android.util.Log.sWarnings = null;
        }
        check("teardown: a stopped callback keeps its confirmation even when logging fails",
                logged.get() && vm.runs.confirmed(1) && !vm.guest.isRunning(),
                "log fault " + logged.get() + ", confirmed " + vm.runs.confirmed(1));
        vm.platform.stopAction = () -> {};
        vm.guest.stop();
    }

    static void switchFault(boolean error) throws Exception {
        Adapter vm = new Adapter();
        Scheduler.Clock clock = () -> System.nanoTime() / 1000000;
        Decoder d = new Decoder(vm, clock);
        byte[] first = {91, 1};
        d.reserve("0/first", first.length);
        HostChecks.taken(d.run(new Decoder.Request(GuestLink.OP_THUMBNAIL, 8, 8, first, first.length,
                first.length, "0/first", true, clock.now() + 3000).forUser(0)));
        CountDownLatch tried = new CountDownLatch(1);
        AtomicBoolean fail = new AtomicBoolean(true);
        vm.platform.stopAction = () -> {
            tried.countDown();
            if (fail.get()) {
                if (error) throw new OutOfMemoryError("after stop requested (injected)");
                throw new IllegalStateException("stop failed, close swallows it");
            }
        };
        AtomicBoolean sent = new AtomicBoolean();
        Decoder.sAllSentForTest = (g, r) -> { if (r.user == 10) sent.set(true); };
        int[] status = HostChecks.unset(1);
        byte[] second = {91, 2};
        d.reserve("10/second", second.length);
        Thread caller = new Thread(() -> status[0] = HostChecks.taken(d.run(new Decoder.Request(
                GuestLink.OP_THUMBNAIL, 8, 8, second, second.length, second.length, "10/second", true,
                clock.now() + 3000).forUser(10))).status);
        try {
            caller.start();
            boolean saw = tried.await(1, TimeUnit.SECONDS);
            Thread.sleep(500); // more than two scheduler retries after the platform changed state
            check("teardown: a user switch stays pending after " + (error ? "Error" : "swallowed close failure"),
                    saw && d.switches() == 0 && !sent.get() && caller.isAlive()
                    && ClaimChecks.field(vm.guest, "mVm") == vm.platform,
                    "switches " + d.switches() + ", sent next user " + sent + ", caller waiting " + caller.isAlive()
                    + ", retained " + (ClaimChecks.field(vm.guest, "mVm") == vm.platform));
            fail.set(false);
            caller.join(4000);
            check("teardown: the next user is served only after successful retry, Error " + error,
                    !caller.isAlive() && status[0] == GuestLink.OK && d.switches() == 1 && sent.get(),
                    "status " + status[0] + ", switches " + d.switches() + ", sent " + sent);
        } finally {
            fail.set(false);
            caller.join(4000);
            Decoder.sAllSentForTest = null;
        }
        d.clearCache();
    }
}
