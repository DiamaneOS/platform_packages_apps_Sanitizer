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
import java.lang.reflect.Method;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantLock;

/** Recovery observations belong to the generation that requested them. */
final class HealthChecks {
    static boolean probe(Decoder d, int generation) throws Exception {
        Method m;
        try { m = Decoder.class.getDeclaredMethod("otherLaneAlive", boolean.class, int.class); }
        catch (NoSuchMethodException before) {
            m = Decoder.class.getDeclaredMethod("otherLaneAlive", boolean.class);
            m.setAccessible(true);
            return (Boolean) m.invoke(d, false);
        }
        m.setAccessible(true);
        return (Boolean) m.invoke(d, false, generation);
    }
    static HostChecks.FakeVm vm() {
        HostChecks.FakeVm vm = new HostChecks.FakeVm();
        vm.lanes = true;
        vm.countStarts = true;
        vm.smallAlways = HostChecks.cat(HostChecks.reply(GuestLink.REPLY_MAGIC, 0, 0, 0, 0, 0, 0),
                HostChecks.end(0));
        return vm;
    }
    static void productionProbe() throws Exception {
        java.util.concurrent.atomic.AtomicInteger made = new java.util.concurrent.atomic.AtomicInteger();
        java.util.concurrent.atomic.AtomicInteger opened = new java.util.concurrent.atomic.AtomicInteger();
        android.system.virtualmachine.VirtualMachine[] platform = new android.system.virtualmachine.VirtualMachine[1];
        GuestVm guest = new GuestVm(new android.content.Context(), null, null, 1, false, () -> {
            made.incrementAndGet();
            platform[0] = new android.system.virtualmachine.VirtualMachine();
            platform[0].connector = port -> {
                opened.incrementAndGet();
                byte[] pong = HostChecks.cat(HostChecks.reply(GuestLink.REPLY_MAGIC, 0, 0, 0, 0, 0, 0), HostChecks.end(0));
                return new android.os.ParcelFileDescriptor(android.system.Os.open(pong, false));
            };
            return platform[0];
        }, Runnable::run);
        boolean absent = !guest.probe(false, 1, android.os.SystemClock.uptimeMillis() + 100) && made.get() == 0;
        java.lang.reflect.Method start = GuestVm.class.getDeclaredMethod("start"); start.setAccessible(true);
        start.invoke(guest);
        boolean stale = !guest.probe(false, 2, android.os.SystemClock.uptimeMillis() + 100) && opened.get() == 0;
        boolean live = guest.probe(false, 1, android.os.SystemClock.uptimeMillis() + 100);
        boolean failed = !guest.probe(false, 1, android.os.SystemClock.uptimeMillis() + 100);
        check("health: the production probe neither creates nor stops a VM on failure",
                absent && stale && live && failed && guest.isRunning() && platform[0].stops == 0 && made.get() == 1,
                "absent " + absent + ", stale " + stale + ", live " + live + ", failed " + failed
                + ", creates " + made + ", stops " + platform[0].stops);
        guest.stop(); start.invoke(guest);
        check("health: the production probe refuses the old generation after a fresh start",
                !guest.probe(false, 1, android.os.SystemClock.uptimeMillis() + 100)
                && guest.generation() == 2 && platform[0].stops == 0,
                "generation " + guest.generation() + ", stops " + platform[0].stops);
        guest.stop();
    }

    static void run() throws Exception {
        productionProbe();
        HostChecks.FakeVm missing = vm();
        Decoder d = new Decoder(missing);
        boolean healthy = probe(d, 1);
        check("health: an observation never starts a stopped VM", !healthy && missing.generation() == 1
                && missing.smallLinks == 0, "healthy " + healthy + ", generation " + missing.generation()
                + ", acquisitions " + missing.smallLinks);

        HostChecks.FakeVm replacement = vm();
        replacement.startedAgain();
        Decoder newer = new Decoder(replacement, () -> 100000);
        healthy = probe(newer, 1);
        check("health: an old timeout never probes the replacement", !healthy && replacement.smallLinks == 0,
                "healthy " + healthy + ", replacement acquisitions " + replacement.smallLinks);
        long[] heard = (long[]) ClaimChecks.field(newer, "mLastHeard");
        heard[1] = 100000;
        try { ((int[]) ClaimChecks.field(newer, "mHeardGeneration"))[1] = 1; }
        catch (NoSuchFieldException before) {}
        ReentrantLock lock = ((ReentrantLock[]) ClaimChecks.field(newer, "mLaneLock"))[1];
        CountDownLatch held = new CountDownLatch(1), release = new CountDownLatch(1);
        Thread busy = new Thread(() -> {
            lock.lock(); held.countDown();
            try { release.await(); } catch (InterruptedException ignored) {}
            finally { lock.unlock(); }
        });
        busy.start(); held.await(1, TimeUnit.SECONDS);
        try {
            healthy = probe(newer, 2);
            check("health: a recent answer from an old start cannot attest the replacement", !healthy,
                    "old cached observation accepted " + healthy);
        } finally { release.countDown(); busy.join(1000); }

        VmRetry retry = new VmRetry();
        retry.failed(1, 1, 100);
        boolean retained = !retry.mayStart(2, 1099) && retry.mayStart(2, 1100);
        check("health: a failed fresh start keeps its delay across the next generation", retained,
                "retained failure deadline " + retained);
        retry.started(2, 2);
        boolean fresh = retry.mayStart(2, 100);
        retry.failed(1, 2, 100);
        retry.failed(2, 2, 100);
        retry.answered(1, 2);
        retry.started(1, 2);
        boolean kept = !retry.mayStart(2, 1099) && retry.mayStart(2, 1100);
        retry.started(3, 3);
        check("health: stale failure or success cannot alter a successful replacement's own retry",
                fresh && kept && retry.mayStart(3, 100), "successful start free " + fresh + ", own delay kept " + kept);
    }
}
