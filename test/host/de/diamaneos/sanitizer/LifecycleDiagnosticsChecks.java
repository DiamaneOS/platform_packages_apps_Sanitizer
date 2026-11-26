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
import android.system.virtualmachine.VirtualMachine.LifecycleOutcome;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/** Restricted diagnostics are passive and retain the original blocked time across retries. */
final class LifecycleDiagnosticsChecks {
    static void run() throws Exception {
        long[] now = {0}; android.os.SystemClock.modelTime.set(now);
        try {
            VmRuns runs = new VmRuns();
            int generation = runs.begin();
            runs.startFailed(generation, LifecycleOutcome.UNKNOWN);
            now[0] = 100;
            runs.error(generation, "management contact unavailable");
            String state = runs.diagnostics(now[0]);
            check("diagnostics: reason, generation and first-blocked time survive a later error",
                    state.contains("generation=1") && state.contains("first-blocked-uptime-ms=0")
                    && state.contains("management contact unavailable"), state);
            runs.claimRecovery(generation, now[0]);
            check("diagnostics: an active platform attempt is explicit", runs.diagnostics(now[0]).contains("retry-status=in-progress"), runs.diagnostics(now[0]));
            runs.recoveryReturned(generation);
            check("diagnostics: paced retry reports its deadline", runs.diagnostics(now[0]).contains("retry-status=waiting")
                    && runs.diagnostics(now[0]).contains("retry-in-ms=200"), runs.diagnostics(now[0]));
            runs.observe(generation, LifecycleOutcome.CHILD_EXIT_OBSERVED);
            runs.retired(generation);
            check("diagnostics: resolved retirement is idle and no longer blocked",
                    runs.diagnostics(now[0]).contains("retry-status=idle") && runs.diagnostics(now[0]).contains("blocked=false"), runs.diagnostics(now[0]));
            for (int i = 0; i < 65; i++) { int next = runs.begin(); runs.ended(next, null); }
            long began = System.nanoTime();
            boolean attributed = runs.endedOnItsOwn(1, 500);
            check("diagnostics: evicted attribution stays unknown promptly without losing end authority",
                    !attributed && runs.confirmed(1) && System.nanoTime() - began < TimeUnit.MILLISECONDS.toNanos(100),
                    "attributed " + attributed + ", confirmed " + runs.confirmed(1));
        } finally { android.os.SystemClock.modelTime.remove(); }
        AtomicInteger creates = new AtomicInteger();
        GuestVm guest = new GuestVm(new android.content.Context(), null, null, 1, false,
                () -> { creates.incrementAndGet(); return new android.system.virtualmachine.VirtualMachine(); }, Runnable::run);
        Decoder decoder = new Decoder(guest, () -> 1000, false);
        CountDownLatch locked = new CountDownLatch(1), release = new CountDownLatch(1);
        Thread holder = new Thread(() -> { synchronized (guest) { locked.countDown(); try { release.await(); } catch (InterruptedException ignored) {} } });
        holder.start();
        Thread[] probe = new Thread[1];
        try {
            if (!locked.await(1, TimeUnit.SECONDS)) throw new AssertionError("guest lock not held");
            StringWriter buffer = new StringWriter();
            probe[0] = new Thread(() -> decoder.dumpLifecycle(new PrintWriter(buffer)));
            probe[0].start(); probe[0].join(200);
            check("diagnostics: passive dump never acquires the VM lock, starts work or changes the cache",
                    !probe[0].isAlive() && creates.get() == 0 && decoder.held() == 0
                    && buffer.toString().contains("lifecycle generation=0") && buffer.toString().contains("startup generation="), buffer.toString());
        } finally {
            release.countDown(); holder.join(1000);
            if (probe[0] != null) probe[0].join(1000);
        }
    }
}
