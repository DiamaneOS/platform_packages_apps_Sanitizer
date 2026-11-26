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

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

/**
 * The VM's starts (VmRuns): an end callback of an old start, held by a latch while the next start begins, never marks
 * the new start stopped. Then the same without the latch, many times over, and the ends this service asked for told
 * apart from ends on their own.
 */
final class VmRunsChecks {
    private VmRunsChecks() {
    }

    static void run() throws Exception {
        VmRuns runs = new VmRuns();
        int first = runs.begin();
        CountDownLatch inCallback = new CountDownLatch(1);
        CountDownLatch go = new CountDownLatch(1);
        VmRuns.sBeforeEndForTest = () -> {
            inCallback.countDown();
            try {
                go.await(5, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                // on
            }
        };
        boolean runsAfter;
        try {
            // The first start's onStopped arrives late: it is held where an end used to read the current start.
            Thread callback = new Thread(() -> runs.ended(first, "VM error 1: late"));
            callback.start();
            inCallback.await(5, TimeUnit.SECONDS);
            VmRuns.sBeforeEndForTest = null;
            runs.stopping();
            runs.ended(first, null);
            int second = runs.begin();
            go.countDown();
            callback.join(5000);
            runsAfter = runs.running(second) && runs.running() && runs.lastError().isEmpty();
        } finally {
            VmRuns.sBeforeEndForTest = null;
            go.countDown();
        }
        check("vm runs: a late end of an old start never marks the new one stopped", runsAfter,
                "the new start runs " + runsAfter + ", error " + runs.lastError());

        // Many restarts with late callbacks of every old start: the current one always runs.
        VmRuns many = new VmRuns();
        boolean always = true;
        int last = many.begin();
        for (int i = 0; i < 500 && always; i++) {
            int old = last;
            Thread late = new Thread(() -> many.ended(old, null));
            many.stopping();
            many.ended(old, null);
            last = many.begin();
            late.start();
            late.join(1000);
            always = many.running(last);
        }
        // An end this service asked for is not one on its own, and the current start's own end stops it.
        many.stopping();
        boolean asked = !many.endedOnItsOwn(last, 0) && !many.running();
        many.ended(last, null);
        int crashed = many.begin();
        many.ended(crashed, "VM error 3: panic");
        boolean own = many.endedOnItsOwn(crashed, 0) && !many.running() && many.lastError().contains("panic");
        check("vm runs: late ends over 500 restarts, stops told apart from crashes", always && asked && own,
                "always running " + always + ", stop asked " + asked + ", crash on its own " + own);

        // Two starts stopped one after the other, then one that crashes: the late end of the first start is no end on
        // its own, and it never takes the crash away from the third.
        VmRuns two = new VmRuns();
        int s1 = two.begin();
        two.stopping();
        two.ended(s1, null);
        int s2 = two.begin();
        two.stopping();
        two.ended(s2, null);
        int s3 = two.begin();
        two.ended(s3, "VM error 3: panic");
        two.ended(s1, null);
        boolean firstAsked = !two.endedOnItsOwn(s1, 0);
        boolean thirdOwn = two.endedOnItsOwn(s3, 0);
        check("vm runs: a late end after two stops is the stop asked for, and keeps another start's crash",
                firstAsked && thirdOwn, "first start stopped by the service " + firstAsked
                        + ", third ended on its own " + thirdOwn);

        stopIfCurrent();
        linkIdentity();
        endBeforeSend();
    }

    // A request on the big lane loses the VM (it ended on its own). While its handler asks how the start ended, the
    // small lane starts the VM again. The old start's handler then stops only its own start, never the new one.
    static void stopIfCurrent() throws Exception {
        HostChecks.FakeVm vm = new HostChecks.FakeVm();
        vm.lanes = true;
        vm.script.add(new HostChecks.DyingChannel(vm, null));
        vm.always = HostChecks.thumbOk(8, 8);
        vm.smallAlways = HostChecks.thumbOk(8, 8);
        vm.onEndAsked = () -> {
            vm.onEndAsked = null;
            vm.startedAgain();
        };
        Scheduler.Clock c = () -> System.nanoTime() / 1000000;
        Decoder d = new Decoder(vm, c);
        byte[] file = new byte[GuestLink.SMALL_INPUT_BYTES + 1];
        d.reserve("0/a", file.length);
        Decoder.Request r = HostChecks.taken(d.run(new Decoder.Request(GuestLink.OP_FRAMES, 8, 8, file, file.length,
                file.length, "0/a", true, c.now() + 3000).forUser(0)));
        int generation = vm.generation();
        check("vm runs: a handler of an ended start never stops the start that replaced it",
                r.status == Decoder.UNAVAILABLE && vm.isRunning() && vm.stops == 0 && generation == 2,
                "status " + r.status + ", running " + vm.isRunning() + ", stops " + vm.stops + ", start "
                        + generation);
    }
    // Replacement between link acquisition and the decoder observing identity must leave the replacement alone.
    static void linkIdentity() throws Exception {
        HostChecks.FakeVm vm = new HostChecks.FakeVm();
        vm.always = HostChecks.thumbOk(8, 8);
        Scheduler.Clock clock = () -> System.nanoTime() / 1000000;
        Decoder d = new Decoder(vm, clock);
        Decoder.sLinkedForTest = link -> {
            Decoder.sLinkedForTest = null;
            vm.startedAgain();
            link.close();
        };
        Decoder.Request r;
        try {
            byte[] file = {81, 1};
            d.reserve("0/identity", file.length);
            r = HostChecks.taken(d.run(new Decoder.Request(GuestLink.OP_THUMBNAIL, 8, 8, file, file.length,
                    file.length, "0/identity", true, clock.now() + 3000).forUser(0)));
        } finally {
            Decoder.sLinkedForTest = null;
        }
        check("vm runs: a replaced link retains its acquired generation and cannot stop the replacement",
                r.status == Decoder.UNAVAILABLE && r.sentTo() == 1 && !r.vmDown && vm.isRunning()
                && vm.stops == 0 && vm.generation() == 2,
                "status " + r.status + ", captured " + r.sentTo() + ", attributed VM failure " + r.vmDown
                + ", running " + vm.isRunning() + ", stops " + vm.stops + ", generation " + vm.generation());
    }
    static void endBeforeSend() throws Exception {
        HostChecks.FakeVm vm = new HostChecks.FakeVm();
        vm.always = HostChecks.thumbOk(8, 8);
        Scheduler.Clock clock = () -> System.nanoTime() / 1000000;
        Decoder d = new Decoder(vm, clock);
        Decoder.sLinkedForTest = link -> {
            Decoder.sLinkedForTest = null;
            vm.died();
            vm.startedAgain();
            link.close();
        };
        byte[] file = {82, 7};
        d.reserve("0/not-sent", file.length);
        Decoder.Request first = HostChecks.taken(d.run(new Decoder.Request(GuestLink.OP_THUMBNAIL, 8, 8,
                file, file.length, file.length, "0/not-sent", true, clock.now() + 3000).forUser(0)));
        d.reserve("0/not-sent", file.length);
        Decoder.Request next = HostChecks.taken(d.run(new Decoder.Request(GuestLink.OP_THUMBNAIL, 8, 8,
                file, file.length, file.length, "0/not-sent", true, clock.now() + 3000).forUser(0)));
        d.clearCache();
        check("vm attribution: a real end before the first write never quarantines the unsent image",
                !first.died && !first.vmDown && next.status == GuestLink.OK && vm.stops == 0
                && HostChecks.idleHeld(d) == 0,
                "first died " + first.died + ", vm down " + first.vmDown + ", next " + next.status
                + ", stops " + vm.stops + ", held " + d.held());
    }

}
