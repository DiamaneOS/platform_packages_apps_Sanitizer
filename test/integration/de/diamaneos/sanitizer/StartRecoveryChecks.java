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
import android.system.virtualmachine.LifecycleBridge;
import android.system.virtualmachine.VirtualMachine.LifecycleOutcome;
import java.util.ArrayList;
import java.util.concurrent.atomic.AtomicInteger;

/** Real Decoder, GuestVm and framework receipt, with delivery controlled independently. */
public final class StartRecoveryChecks {
    static Decoder.Request request(Decoder decoder, byte value, int user) {
        byte[] input = {42, value};
        String lane = user + "/pre-handler";
        if (!decoder.reserve(lane, input.length)) throw new AssertionError("input reservation failed");
        return HostChecks.taken(decoder.run(new Decoder.Request(GuestLink.OP_THUMBNAIL, 2, 2,
                input, input.length, input.length, lane, false, android.os.SystemClock.uptimeMillis() + 3500).forUser(user)));
    }
    static void run() throws Exception {
        AtomicInteger creates = new AtomicInteger();
        ArrayList<LifecycleBridge> instances = new ArrayList<>();
        GuestVm guest = new GuestVm(new android.content.Context(), null, null, 1, false, () -> {
            LifecycleBridge vm = new LifecycleBridge(creates.getAndIncrement() == 0);
            vm.remote.queryContact = false; vm.remote.retireContact = false;
            vm.connector = port -> new android.os.ParcelFileDescriptor(android.system.Os.open(HostChecks.cat(
                    HostChecks.reply(GuestLink.REPLY_MAGIC, 0, 0, 0, 0, 0, 0), HostChecks.end(0),
                    HostChecks.thumbOk(2, 2)), false));
            if (instances.size() != 0) { vm.remote.queryContact = true; vm.remote.retireContact = true; }
            instances.add(vm); return vm;
        }, Runnable::run);
        Decoder decoder = new Decoder(guest);
        Decoder.Request failed = request(decoder, (byte)1, 0);
        LifecycleBridge first = instances.get(0);
        check("pre-handler: start is issued but the real framework receipt has no entered handler",
                failed.status == Decoder.UNAVAILABLE && first.remote.handlers == 0
                && first.getLifecycleOutcome() == LifecycleOutcome.UNKNOWN && first.getStatus() == 0,
                "status " + failed.status + ", handlers " + first.remote.handlers);
        first.remote.queryContact = true; first.remote.retireContact = true;
        Thread.sleep(250);
        Decoder.Request fresh = request(decoder, (byte)2, 10);
        decoder.clearCache();
        check("pre-handler: restored contact permits a fresh successful new-user decode",
                fresh.status == GuestLink.OK && creates.get() == 2 && first.remote.cancelled
                && fresh.answer != null && fresh.answer.pixels != null && fresh.answer.pixels.length == 16 && decoder.held() == 0,
                "status " + fresh.status + ", creates " + creates + ", held " + decoder.held());
        try { guest.stop(); } catch (RuntimeException ignored) {}

        LifecycleBridge cancelled = new LifecycleBridge(true);
        try { cancelled.run(); } catch (Exception expected) {}
        LifecycleOutcome outcome = cancelled.retireAndGetLifecycleOutcome();
        boolean rejected = false;
        try { cancelled.remote.start(); } catch (IllegalStateException expected) { rejected = true; }
        check("pre-handler: acknowledged cancellation prohibits a subsequently delivered start",
                outcome == LifecycleOutcome.DEFINITELY_NEVER_LAUNCHED && rejected && !cancelled.remote.child,
                "outcome " + outcome + ", rejected " + rejected);

        LifecycleBridge pending = new LifecycleBridge(true);
        try { pending.run(); } catch (Exception expected) {}
        pending.remote.retireContact = false;
        LifecycleOutcome uncertain = pending.retireAndGetLifecycleOutcome();
        pending.remote.start();
        check("pre-handler: undelivered cancellation stays unknown when the delayed start creates a child",
                uncertain == LifecycleOutcome.UNKNOWN && pending.remote.child && !pending.remote.cancelled
                && pending.getLifecycleOutcome() == LifecycleOutcome.UNKNOWN,
                "outcome " + uncertain + ", child " + pending.remote.child);
        pending.remote.retireContact = true; pending.remote.canObserveExit = false;
        check("pre-handler: a child without observed exit remains unknown after retirement",
                pending.retireAndGetLifecycleOutcome() == LifecycleOutcome.UNKNOWN, "child alive " + pending.remote.child);
        pending.remote.canObserveExit = true;
        check("pre-handler: only observed child exit permits positive retirement",
                pending.retireAndGetLifecycleOutcome() == LifecycleOutcome.CHILD_EXIT_OBSERVED,
                "outcome " + pending.getLifecycleOutcome());
    }
    public static void main(String[] args) throws Exception {
        run();
        var passes = HostChecks.class.getDeclaredField("sPass");
        var failures = HostChecks.class.getDeclaredField("sFail");
        passes.setAccessible(true); failures.setAccessible(true);
        int fail = failures.getInt(null);
        System.out.println("INTEGRATION-DONE pass=" + passes.getInt(null) + " fail=" + fail);
        if (fail != 0) throw new AssertionError("integrated lifecycle checks failed");
    }
}
