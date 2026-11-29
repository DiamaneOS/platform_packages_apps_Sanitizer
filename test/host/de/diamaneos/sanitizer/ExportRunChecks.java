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

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

/**
 * A clean copy an app's file needs (an export domain's urgent request) during a burst of SystemUI's shared images: the
 * burst stays in one VM start and the copy gets a start of its own after it, and that start ends as soon as the copy is
 * done, so the next shared image finds a run it may join without a hold.
 */
final class ExportRunChecks {
    private ExportRunChecks() {
    }

    // Waits until the test clock moved on by at least {@code ms}: gaps between requests are the clock's, whatever the
    // load of the machine that runs the checks.
    static void advance(AtomicLong clock, long ms) throws InterruptedException {
        final long until = clock.get() + ms;
        while (clock.get() < until) {
            Thread.sleep(1);
        }
    }

    private static Thread backgroundRequest(Decoder d, byte[] file, int user, String lane, int[] status, int at) {
        Thread t = new Thread(() -> {
            if (!d.reserve(lane, file.length)) {
                status[at] = -99;
                return;
            }
            Decoder.Request q = new Decoder.Request(GuestLink.OP_THUMBNAIL, 8, 8, file, file.length, file.length,
                    lane, false, HostChecks.FAR).forUser(user);
            Decoder.Request r = HostChecks.taken(d.run(q));
            status[at] = r.status;
        });
        t.start();
        return t;
    }

    static void run() throws Exception {
        AtomicLong clock = new AtomicLong(1000);
        Scheduler.Clock c = clock::get;
        Thread ticker = new Thread(() -> {
            try {
                for (;;) {
                    Thread.sleep(5);
                    clock.addAndGet(50);
                }
            } catch (InterruptedException e) {
                // done
            }
        });
        ticker.setDaemon(true);
        ticker.start();
        Map<String, Integer> start = new ConcurrentHashMap<>();
        Decoder.sAllSentForTest = (generation, r) -> start.put(r.lane, generation);
        Decoder.sLimits = HostChecks.NO_IDLE_RESTARTS;
        try {
            HostChecks.FakeVm vm = new HostChecks.FakeVm();
            vm.countStarts = true;
            vm.alwaysMade = () -> new ExportChecks.SlowOpChannel(HostChecks.thumbOk(8, 8), 40);
            vm.smallAlwaysMade = () -> new ExportChecks.SlowOpChannel(HostChecks.thumbOk(8, 8), 40);
            Decoder d = new Decoder(vm, c);
            int export = d.exportOwner(0, ExportDomains.APK_ASSETS, "installed:p:serial0");
            int[] st = HostChecks.unset(4);
            Thread s1 = OwnerChecks.request(d, new byte[] {1, 3}, 0, true, "0/com.android.systemui/s1", st, 0);
            advance(clock, 100);
            Thread e = OwnerChecks.request(d, new byte[] {2, 3}, export, false, export + "/?gate:android@1000/e", st,
                    1);
            advance(clock, 50);
            Thread s2 = OwnerChecks.request(d, new byte[] {3, 3}, 0, true, "0/com.android.systemui/s2", st, 2);
            s1.join(60000);
            s2.join(60000);
            e.join(60000);
            Integer g1 = start.get("0/com.android.systemui/s1"), g2 = start.get("0/com.android.systemui/s2");
            Integer ge = start.get(export + "/?gate:android@1000/e");
            check("export run: a clean copy during SystemUI's burst waits, the burst stays in one VM start",
                    g1 != null && g1.equals(g2) && ge != null && !ge.equals(g1),
                    "starts s1 " + g1 + " s2 " + g2 + " copy " + ge + ", statuses " + java.util.Arrays.toString(st));
            // A copy alone: its run ends once the copy is done, so the next shared image waits for no hold.
            Decoder d2 = new Decoder(vm, c);
            int export2 = d2.exportOwner(0, ExportDomains.APK_ASSETS, "installed:q:serial0");
            int[] st2 = HostChecks.unset(2);
            OwnerChecks.request(d2, new byte[] {5, 3}, export2, false, export2 + "/?gate:android@1000/e2", st2, 0)
                    .join(60000);
            advance(clock, 600);
            long asked = clock.get();
            OwnerChecks.request(d2, new byte[] {4, 3}, 0, true, "0/com.android.systemui/s3", st2, 1).join(60000);
            long waited = clock.get() - asked;
            Integer g3 = start.get("0/com.android.systemui/s3"), g4 = start.get(export2 + "/?gate:android@1000/e2");
            check("export run: once the copy is done its run ends, the next shared image waits no hold",
                    g3 != null && !g3.equals(g4) && waited < Decoder.HOLD_MAX_MILLIS && HostChecks.allOk(st2),
                    "start " + g3 + " after the copy's " + g4 + ", waited " + waited + " ms, statuses "
                            + java.util.Arrays.toString(st2));
            // The run holds user 0's per-user content (a widget's image) when the copy comes: SystemUI's shared images
            // of that user still go into the same start, the copy waits for the burst's pause.
            // A VM of its own: an earlier decoder's lingering export run may still restart the shared one.
            HostChecks.FakeVm vm3 = new HostChecks.FakeVm();
            vm3.countStarts = true;
            vm3.alwaysMade = () -> new ExportChecks.SlowOpChannel(HostChecks.thumbOk(8, 8), 40);
            vm3.smallAlwaysMade = () -> new ExportChecks.SlowOpChannel(HostChecks.thumbOk(8, 8), 40);
            Decoder d3 = new Decoder(vm3, c);
            int export3 = d3.exportOwner(0, ExportDomains.APK_ASSETS, "installed:r:serial0");
            int[] st3 = HostChecks.unset(4);
            OwnerChecks.request(d3, new byte[] {6, 3}, 0, false, "0/widgets/p0", st3, 0).join(60000);
            OwnerChecks.request(d3, new byte[] {7, 3}, 0, true, "0/com.android.systemui/s4", st3, 1).join(60000);
            Thread e3 = OwnerChecks.request(d3, new byte[] {8, 3}, export3, false, export3 + "/?gate:android@1000/e3",
                    st3, 2);
            advance(clock, 300);
            Thread s5 = OwnerChecks.request(d3, new byte[] {9, 3}, 0, true, "0/com.android.systemui/s5", st3, 3);
            s5.join(60000);
            e3.join(60000);
            Integer p0 = start.get("0/widgets/p0"), g5 = start.get("0/com.android.systemui/s5");
            Integer g6 = start.get(export3 + "/?gate:android@1000/e3");
            check("export run: a run holding the user's own content keeps the burst before the copy",
                    p0 != null && p0.equals(g5) && g6 != null && !g6.equals(p0) && HostChecks.allOk(st3),
                    "starts p0 " + p0 + " s5 " + g5 + " copy " + g6 + ", statuses " + java.util.Arrays.toString(st3));
            // Two copies of one owner a moment apart (an app's icons in two sizes): one export run, one VM start.
            HostChecks.FakeVm vm4 = new HostChecks.FakeVm();
            vm4.countStarts = true;
            vm4.alwaysMade = () -> new ExportChecks.SlowOpChannel(HostChecks.thumbOk(8, 8), 40);
            vm4.smallAlwaysMade = () -> new ExportChecks.SlowOpChannel(HostChecks.thumbOk(8, 8), 40);
            Decoder d4 = new Decoder(vm4, c);
            int export4 = d4.exportOwner(0, ExportDomains.APK_ASSETS, "installed:t:serial0");
            int[] st4 = HostChecks.unset(2);
            OwnerChecks.request(d4, new byte[] {10, 3}, export4, false, export4 + "/?gate:android@1000/c1", st4, 0)
                    .join(60000);
            advance(clock, 50);
            OwnerChecks.request(d4, new byte[] {11, 3}, export4, false, export4 + "/?gate:android@1000/c2", st4, 1)
                    .join(60000);
            Integer c1 = start.get(export4 + "/?gate:android@1000/c1");
            Integer c2 = start.get(export4 + "/?gate:android@1000/c2");
            check("export run: a copy of the same owner that follows at once joins the run",
                    c1 != null && c1.equals(c2) && HostChecks.allOk(st4),
                    "starts c1 " + c1 + " c2 " + c2 + ", statuses " + java.util.Arrays.toString(st4));
            // SystemUI's images first: a copy that comes 1.6 s after a shared image and 0.6 s before the next one waits
            // for it, and the two shared images share one VM start.
            HostChecks.FakeVm vm5 = new HostChecks.FakeVm();
            vm5.countStarts = true;
            vm5.alwaysMade = () -> new ExportChecks.SlowOpChannel(HostChecks.thumbOk(8, 8), 40);
            vm5.smallAlwaysMade = () -> new ExportChecks.SlowOpChannel(HostChecks.thumbOk(8, 8), 40);
            Decoder d5 = new Decoder(vm5, c);
            int export5 = d5.exportOwner(0, ExportDomains.APK_ASSETS, "installed:u:serial0");
            int[] st5 = HostChecks.unset(3);
            OwnerChecks.request(d5, new byte[] {12, 3}, 0, true, "0/com.android.systemui/s6", st5, 0).join(60000);
            advance(clock, 1600);
            Thread e5 = OwnerChecks.request(d5, new byte[] {13, 3}, export5, false, export5 + "/?gate:android@1000/e5",
                    st5, 1);
            advance(clock, 600);
            Thread s7 = OwnerChecks.request(d5, new byte[] {14, 3}, 0, true, "0/com.android.systemui/s7", st5, 2);
            s7.join(60000);
            e5.join(60000);
            Integer h6 = start.get("0/com.android.systemui/s6"), h7 = start.get("0/com.android.systemui/s7");
            Integer h8 = start.get(export5 + "/?gate:android@1000/e5");
            check("export run: a copy waits for SystemUI's next shared image, within its cap",
                    h6 != null && h6.equals(h7) && h8 != null && h8 > h7 && HostChecks.allOk(st5),
                    "starts s6 " + h6 + " s7 " + h7 + " copy " + h8 + ", statuses " + java.util.Arrays.toString(st5));
            // The cap: under steady shared images a copy still gets the VM within EXPORT_HOLD_CAP_MILLIS (and a start).
            HostChecks.FakeVm vm6 = new HostChecks.FakeVm();
            vm6.countStarts = true;
            vm6.alwaysMade = () -> new ExportChecks.SlowOpChannel(HostChecks.thumbOk(8, 8), 40);
            vm6.smallAlwaysMade = () -> new ExportChecks.SlowOpChannel(HostChecks.thumbOk(8, 8), 40);
            Decoder d6 = new Decoder(vm6, c);
            int export6 = d6.exportOwner(0, ExportDomains.APK_ASSETS, "installed:v:serial0");
            int[] st6 = HostChecks.unset(1);
            int[] stShared = HostChecks.unset(30);
            OwnerChecks.request(d6, new byte[] {15, 3}, 0, true, "0/com.android.systemui/t0", stShared, 0).join(60000);
            long asked6 = clock.get();
            Thread e6 = OwnerChecks.request(d6, new byte[] {16, 3}, export6, false, export6 + "/?gate:android@1000/e6",
                    st6, 0);
            for (int i = 1; i < 30 && e6.isAlive(); i++) {
                advance(clock, 300); // between SystemUI's images
                OwnerChecks.request(d6, new byte[] {17, (byte) i}, 0, true, "0/com.android.systemui/t" + i, stShared,
                        i);
            }
            e6.join(60000);
            long took6 = clock.get() - asked6;
            check("export run: under steady shared images a copy is never starved (cap)",
                    HostChecks.allOk(st6) && took6 < Decoder.EXPORT_HOLD_CAP_MILLIS + 3000, "copy answered after "
                            + took6 + " ms, cap " + Decoder.EXPORT_HOLD_CAP_MILLIS);
            // Background clean copy during SystemUI's burst (AppIcons CleanImages.background): must not preempt
            // SystemUI's shared images by switching the VM immediately after the first shared image.
            HostChecks.FakeVm vm7 = new HostChecks.FakeVm();
            vm7.countStarts = true;
            vm7.alwaysMade = () -> new ExportChecks.SlowOpChannel(HostChecks.thumbOk(8, 8), 40);
            vm7.smallAlwaysMade = () -> new ExportChecks.SlowOpChannel(HostChecks.thumbOk(8, 8), 40);
            Decoder d7 = new Decoder(vm7, c);
            int export7 = d7.exportOwner(0, ExportDomains.APK_ASSETS, "installed:w:serial0");
            int[] st7 = HostChecks.unset(3);
            advance(clock, Decoder.IDLE_SWITCH_MILLIS + 100);
            OwnerChecks.request(d7, new byte[] {18, 3}, 0, true, "0/com.android.systemui/bg1", st7, 0).join(60000);
            Thread eb7 = backgroundRequest(d7, new byte[] {19, 3}, export7, export7 + "/installed:w:serial0", st7, 1);
            advance(clock, 100);
            Thread s8 = OwnerChecks.request(d7, new byte[] {20, 3}, 0, true, "0/com.android.systemui/bg2", st7, 2);
            s8.join(60000);
            eb7.join(60000);
            Integer bg1 = start.get("0/com.android.systemui/bg1"), bg2 = start.get("0/com.android.systemui/bg2");
            Integer bge = start.get(export7 + "/installed:w:serial0");
            check("export run: a background copy during SystemUI's burst waits, the burst stays in one VM start",
                    bg1 != null && bg1.equals(bg2) && bge != null && bge > bg2 && HostChecks.allOk(st7),
                    "starts bg1 " + bg1 + " bg2 " + bg2 + " copy " + bge + ", statuses "
                            + java.util.Arrays.toString(st7));
            // Background clean copy arriving just ahead of SystemUI's direct decode after the VM was idle: settles
            // briefly so the shared decode of the same notification runs in the warm VM without waiting on two restarts.
            HostChecks.FakeVm vm8 = new HostChecks.FakeVm();
            vm8.countStarts = true;
            vm8.alwaysMade = () -> new ExportChecks.SlowOpChannel(HostChecks.thumbOk(8, 8), 40);
            vm8.smallAlwaysMade = () -> new ExportChecks.SlowOpChannel(HostChecks.thumbOk(8, 8), 40);
            Decoder d8 = new Decoder(vm8, c);
            int export8 = d8.exportOwner(0, ExportDomains.APK_ASSETS, "installed:x:serial0");
            int[] st8 = HostChecks.unset(3);
            OwnerChecks.request(d8, new byte[] {21, 3}, 0, true, "0/com.android.systemui/idle0", st8, 0).join(60000);
            advance(clock, Decoder.EXPORT_PAUSE_MILLIS + 1000);
            Thread eb8 = backgroundRequest(d8, new byte[] {22, 3}, export8, export8 + "/installed:x:serial0", st8, 1);
            advance(clock, 100);
            Thread s9 = OwnerChecks.request(d8, new byte[] {23, 3}, 0, true, "0/com.android.systemui/idle1", st8, 2);
            s9.join(60000);
            eb8.join(60000);
            Integer i0 = start.get("0/com.android.systemui/idle0"), i1 = start.get("0/com.android.systemui/idle1");
            Integer ie = start.get(export8 + "/installed:x:serial0");
            check("export run: a background copy on an idle VM settles so a shared decode right behind it goes first",
                    i0 != null && i0.equals(i1) && ie != null && ie > i1 && HostChecks.allOk(st8),
                    "starts idle0 " + i0 + " idle1 " + i1 + " copy " + ie + ", statuses "
                            + java.util.Arrays.toString(st8));
            // Fresh empty VM: a background copy arriving just before a shared decode must not claim the fresh VM
            // through mayRun before settling.
            HostChecks.FakeVm vm9 = new HostChecks.FakeVm();
            vm9.countStarts = true;
            vm9.alwaysMade = () -> new ExportChecks.SlowOpChannel(HostChecks.thumbOk(8, 8), 40);
            vm9.smallAlwaysMade = () -> new ExportChecks.SlowOpChannel(HostChecks.thumbOk(8, 8), 40);
            Decoder d9 = new Decoder(vm9, c);
            int export9 = d9.exportOwner(0, ExportDomains.APK_ASSETS, "installed:y:serial0");
            int[] st9 = HostChecks.unset(2);
            Thread eb9 = backgroundRequest(d9, new byte[] {24, 3}, export9, export9 + "/installed:y:serial0", st9, 0);
            advance(clock, 100);
            Thread s10 = OwnerChecks.request(d9, new byte[] {25, 3}, 0, true, "0/com.android.systemui/fresh1", st9, 1);
            s10.join(60000);
            eb9.join(60000);
            Integer f1 = start.get("0/com.android.systemui/fresh1");
            Integer fe = start.get(export9 + "/installed:y:serial0");
            check("export run: a background copy does not claim a fresh VM ahead of an arriving shared decode",
                    f1 != null && fe != null && fe > f1 && HostChecks.allOk(st9),
                    "starts fresh1 " + f1 + " copy " + fe + ", statuses " + java.util.Arrays.toString(st9));
        } finally {
            ticker.interrupt();
            Decoder.sAllSentForTest = null;
            Decoder.sLimits = Decoder.DEFAULT_LIMITS;
        }
    }
}
