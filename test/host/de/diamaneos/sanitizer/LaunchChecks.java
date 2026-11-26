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
import android.os.SystemClock;
import android.system.virtualmachine.VirtualMachine;
import java.lang.reflect.Method;
import java.lang.reflect.InvocationTargetException;
import java.util.concurrent.atomic.AtomicInteger;

/** Launch boundary controls with independent created-child evidence. */
final class LaunchChecks {
    static void run() throws Exception {
        beforeChild();
        ambiguousDead();
        consecutiveStarts();
        confirmedRetirement();
    }
    static boolean start(GuestVm guest) throws Exception {
        Method start = GuestVm.class.getDeclaredMethod("start");
        start.setAccessible(true);
        try { start.invoke(guest); return guest.isRunning(); }
        catch (InvocationTargetException expected) { return false; }
    }
    static void beforeChild() throws Exception {
        AtomicInteger creates = new AtomicInteger();
        VirtualMachine[] first = new VirtualMachine[1];
        GuestVm guest = new GuestVm(new android.content.Context(), null, null, 1, false, () -> {
            VirtualMachine vm = new VirtualMachine();
            if (creates.getAndIncrement() == 0) {
                first[0] = vm;
                vm.beforeChild = () -> { throw new java.io.IOException("crosvm spawn before a child exists"); };
            }
            return vm;
        }, Runnable::run);
        long[] now = {10000}; SystemClock.modelTime.set(now);
        try {
            boolean failed = !start(guest);
            now[0] += 2500;
            boolean recovered = start(guest);
            check("launch: raw Failed without a child retires and permits an independent successful instance",
                    failed && recovered && creates.get() == 2, "recovered " + recovered + ", instances " + creates);
            first[0].deliver(1);
            try { guest.stop(); } catch (IllegalStateException ignored) {}
        } finally { SystemClock.modelTime.remove(); }
    }
    static void ambiguousDead() throws Exception {
        VirtualMachine platform = new VirtualMachine();
        platform.afterStart = () -> { throw new java.io.IOException("result lost after child creation"); };
        GuestVm guest = new GuestVm(new android.content.Context(), null, null, 1, false, () -> platform, Runnable::run);
        start(guest);
        platform.queryFails = true;
        platform.deliverUnknown(18);
        VmRuns runs = (VmRuns) ClaimChecks.field(guest, "mRuns");
        check("launch: an unproven positive stop reason cannot confirm a possibly running child",
                !runs.confirmed(1), "confirmed " + runs.confirmed(1));
        platform.queryFails = false; platform.deliver(1);
        try { guest.stop(); } catch (IllegalStateException ignored) {}
    }
    static void consecutiveStarts() throws Exception {
        AtomicInteger creates = new AtomicInteger();
        java.util.concurrent.atomic.AtomicBoolean allowSuccess = new java.util.concurrent.atomic.AtomicBoolean();
        GuestVm guest = new GuestVm(new android.content.Context(), null, null, 1, false, () -> {
            creates.incrementAndGet();
            VirtualMachine vm = new VirtualMachine();
            if (!allowSuccess.get()) vm.beforeCreate = () -> { throw new java.io.IOException("service create failure"); };
            vm.connector = port -> new android.os.ParcelFileDescriptor(android.system.Os.open(HostChecks.cat(
                    HostChecks.reply(GuestLink.REPLY_MAGIC, 0, 0, 0, 0, 0, 0), HostChecks.end(0)), false));
            return vm;
        }, Runnable::run);
        VmRetry retry = new VmRetry();
        long[] now = {100000}; SystemClock.modelTime.set(now);
        try {
            for (int i = 0; i < 11; i++) {
                Decoder.Attempt attempt = new Decoder.Attempt();
                try { guest.link(false, now[0] + 1000, attempt); } catch (java.io.IOException expected) {}
                int generation = guest.generation();
                retry.failed(attempt.generation, generation, now[0]);
                long delay = Math.min(Decoder.BACKOFF_MIN << i, Decoder.BACKOFF_MAX);
                check("backoff: fresh failed acquisition " + (i + 1) + " retains its consecutive-start delay",
                        creates.get() == i + 1 && !retry.mayStart(generation, now[0] + delay - 1)
                        && retry.mayStart(generation, now[0] + delay),
                        "generation " + generation + ", instances " + creates + ", expected delay " + delay);
                now[0] += delay;
            }
            int g = guest.generation();
            retry.failed(g, g, now[0]);
            try {
                java.lang.reflect.Method old = VmRetry.class.getDeclaredMethod("stopped", int.class);
                old.setAccessible(true); old.invoke(retry, g);
            } catch (NoSuchMethodException noRetirementReset) {}
            check("backoff: confirmed retirement cannot reset a failed-start streak",
                    !retry.mayStart(g, now[0]), "start allowed at retirement " + retry.mayStart(g, now[0]));
            allowSuccess.set(true);
            Decoder.Attempt good = new Decoder.Attempt();
            Decoder.Connection linked = guest.link(false, now[0] + 1000, good);
            retry.started(good.generation, guest.generation());
            check("backoff: only a successful current start resets the capped outage",
                    good.started && retry.mayStart(good.generation, now[0]), "successful generation " + good.generation);
            guest.stop();
            Decoder.Attempt partial = new Decoder.Attempt();
            try { guest.link(false, now[0], partial); } catch (java.io.IOException expected) {}
            retry.failed(good.generation, guest.generation(), now[0]);
            retry.started(partial.generation, guest.generation());
            retry.failed(partial.generation, guest.generation(), now[0]);
            check("backoff: a successful run followed by link failure begins a new minimum-delay streak",
                    partial.started && !retry.mayStart(partial.generation, now[0] + Decoder.BACKOFF_MIN - 1)
                    && retry.mayStart(partial.generation, now[0] + Decoder.BACKOFF_MIN),
                    "captured run success " + partial.started + ", generation " + partial.generation);
        } finally { SystemClock.modelTime.remove(); }
    }
    static void confirmedRetirement() throws Exception {
        GuestVmChecks.Adapter vm = new GuestVmChecks.Adapter();
        java.util.concurrent.atomic.AtomicInteger closes = new java.util.concurrent.atomic.AtomicInteger();
        java.util.concurrent.atomic.AtomicBoolean fail = new java.util.concurrent.atomic.AtomicBoolean(true);
        GuestLink link = new GuestLink(new GuestLink.Channel() {
            public int read(byte[] b, int o, int n, long d) { return 0; }
            public void write(byte[] b, int o, int n, long d) {}
            public void close() { closes.incrementAndGet(); if (fail.get()) throw new OutOfMemoryError("retirement after confirmed end"); }
        }, false);
        ((GuestLink[]) ClaimChecks.field(vm.guest, "mLinks"))[0] = link;
        long[] now = {100000}; SystemClock.modelTime.set(now);
        try {
            vm.runs.ended(1, null);
            for (int i = 0; i < 3; i++) try { vm.guest.stop(); } catch (IllegalStateException | OutOfMemoryError expected) {}
            check("retirement: confirmed exit grants one immediate close attempt and then paces errors", closes.get() == 1,
                    "immediate link closes " + closes);
            vm.runs.ended(1, null);
            try { vm.guest.stop(); } catch (IllegalStateException | OutOfMemoryError expected) {}
            check("retirement: a duplicate end cannot reset a failed retirement deadline", closes.get() == 1,
                    "closes after duplicate end " + closes);
            now[0] += VmRuns.RETRY_MIN; fail.set(false); vm.guest.stop();
        } finally { SystemClock.modelTime.remove(); }
    }
}
