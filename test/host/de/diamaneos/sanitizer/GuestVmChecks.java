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
            set(guest, "mVm", platform);
            links.always = HostChecks.thumbOk(8, 8);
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
        retryReference();
        callbackProof();
        stoppedCallbackSurvivesLogging();
        switchFault(false);
        switchFault(true);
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
        android.util.Log.sWarnings = (tag, message) -> {
            if (tag.equals("DecoderVm")) throw new OutOfMemoryError("stopped callback logging (injected)");
        };
        boolean fault = false;
        try {
            callback.onStopped(vm.platform, 0);
        } catch (OutOfMemoryError e) {
            fault = true;
        } finally {
            android.util.Log.sWarnings = null;
        }
        check("teardown: a stopped callback keeps its confirmation even when logging fails",
                fault && vm.runs.confirmed(1) && !vm.guest.isRunning(),
                "log fault " + fault + ", confirmed " + vm.runs.confirmed(1));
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
