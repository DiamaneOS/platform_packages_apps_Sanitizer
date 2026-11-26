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

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * Whose image a request is (Owners), and the two user rules of the VM runs with those owners end to end: a request
 * labelled by the rules for the system server's own work of another user (the user switching dialog's icon), then run
 * against a VM that holds or later takes a user's per-user content.
 */
final class OwnerChecks {
    private OwnerChecks() {
    }

    // User 0 with a work profile (10) and Private Space (11), and a secondary user (12).
    static final Owners.Users USERS = new Owners.Users() {
        @Override
        public int profileParent(int user) {
            return user == 10 || user == 11 ? 0 : -1;
        }

        @Override
        public boolean actsForAllUsers(int uid) {
            return uid == 10_050; // SystemUI holds INTERACT_ACROSS_USERS_FULL
        }

        @Override
        public boolean actsInProfileGroup(int uid) {
            return uid == 1_010_070; // a work profile app holding INTERACT_ACROSS_USERS
        }

        @Override
        public int userOf(int uid) {
            return uid / 100_000;
        }

        @Override
        public boolean nameable(int user, int uid) {
            // User 13 is locked, the work profile 10 in quiet mode when QUIET, Private Space (11) hidden.
            return user != 13 && !(user == 10 && QUIET[0]) && (user != 11 || uid == 10_050);
        }
    };
    static final boolean[] QUIET = {false};

    static String decide(Owners.Caller caller, int callerUser, int asked, int forUid) {
        try {
            // A caller of no permission (app id 10999) of that user.
            return String.valueOf(Owners.decide(caller, callerUser * 100_000 + 10_999, callerUser, asked, forUid,
                    USERS));
        } catch (Owners.Refused e) {
            return "refused";
        }
    }

    // A request straight from an app process (not the system server) naming {@code asked}: a test caller.
    static String direct(int uid, int asked) {
        return direct(Owners.Caller.TEST, uid, asked);
    }

    static String direct(Owners.Caller caller, int uid, int asked) {
        try {
            return String.valueOf(Owners.decide(caller, uid, uid / 100_000, asked, -1, USERS));
        } catch (Owners.Refused e) {
            return "refused";
        }
    }

    static void run() throws Exception {
        rules();
        quotaParents();
        bothDirections();
    }

    static void rules() {
        final Owners.Caller ss = Owners.Caller.SYSTEM_SERVER;
        check("a direct caller cannot name the server synthetic domain",
                decide(Owners.Caller.SYSTEMUI, 0, Owners.SYSTEM_OWN, -1).equals("refused"), "");
        check("the synthetic domain is issued only for unnamed server data",
                decide(ss, 0, Owners.SYSTEM_OWN, -1).equals("refused"), "");
        check("owners: the system server's dialog names the user it switches to",
                decide(ss, 0, 12, -1).equals("12"), decide(ss, 0, 12, -1));
        check("owners: the system server's own work of no named user is kept apart from every user's",
                decide(ss, 0, -10000, -1).equals(String.valueOf(Owners.SYSTEM_OWN)), decide(ss, 0, -10000, -1));
        check("owners: for an app, its own user", decide(ss, 0, -10000, 1_010_057).equals("10"),
                decide(ss, 0, -10000, 1_010_057));
        check("owners: a launcher's work profile thumbnail through the system server",
                decide(ss, 0, 10, 10_066).equals("10"), decide(ss, 0, 10, 10_066));
        check("owners: a launcher's Private Space shortcut through the system server",
                decide(ss, 0, 11, 10_066).equals("11"), decide(ss, 0, 11, 10_066));
        check("owners: SystemUI's cross-user image through the system server",
                decide(ss, 0, 12, 10_050).equals("12"), decide(ss, 0, 12, 10_050));
        check("owners: an app may not have another user's image named outside its profile group",
                decide(ss, 0, 12, 10_066).equals("refused"), decide(ss, 0, 12, 10_066));
        check("owners: a work profile app may not have its parent user's image named",
                decide(ss, 0, 0, 1_010_057).equals("refused"), decide(ss, 0, 0, 1_010_057));
        check("owners: a work profile app may not have its sibling Private Space's image named",
                decide(ss, 0, 11, 1_010_057).equals("refused"), decide(ss, 0, 11, 1_010_057));
        check("owners: a work profile app with INTERACT_ACROSS_USERS names its parent and its sibling",
                decide(ss, 0, 0, 1_010_070).equals("0") && decide(ss, 0, 11, 1_010_070).equals("11"),
                decide(ss, 0, 0, 1_010_070) + " " + decide(ss, 0, 11, 1_010_070));
        check("owners: INTERACT_ACROSS_USERS stays within the profile group",
                decide(ss, 0, 12, 1_010_070).equals("refused"), decide(ss, 0, 12, 1_010_070));
        check("owners: a test caller with INTERACT_ACROSS_USERS_FULL names any user, as Android lets it act",
                direct(10_050, 12).equals("12"), direct(10_050, 12));
        check("owners: a test caller with INTERACT_ACROSS_USERS names its profile group only",
                direct(1_010_070, 0).equals("0") && direct(1_010_070, 12).equals("refused"),
                direct(1_010_070, 0) + " " + direct(1_010_070, 12));
        check("owners: a test caller without a permission names only its own user",
                direct(10_999, 10).equals("refused") && direct(1_010_999, 0).equals("refused"), "");
        check("owners: a production app caller holding the permissions (MediaProvider) names only its own user",
                direct(Owners.Caller.APP, 10_050, 12).equals("refused")
                        && direct(Owners.Caller.APP, 10_050, 10).equals("refused")
                        && direct(Owners.Caller.APP, 1_010_070, 0).equals("refused")
                        && direct(Owners.Caller.APP, 1_010_070, 10).equals("10"),
                direct(Owners.Caller.APP, 10_050, 12) + " " + direct(Owners.Caller.APP, 1_010_070, 0));
        QUIET[0] = true;
        final String quiet = direct(10_050, 10);
        QUIET[0] = false;
        check("owners: a test caller names no locked user, no profile in quiet mode and no hidden profile",
                direct(10_050, 13).equals("refused") && quiet.equals("refused")
                        && direct(1_010_070, 11).equals("refused") && direct(10_050, 11).equals("11")
                        && direct(10_050, 10).equals("10"),
                direct(10_050, 13) + " " + quiet + " " + direct(1_010_070, 11));
        check("owners: SystemUI names every owner", decide(Owners.Caller.SYSTEMUI, 0, 12, -1).equals("12")
                && decide(Owners.Caller.SYSTEMUI, 0, -10000, -1).equals("refused"),
                decide(Owners.Caller.SYSTEMUI, 0, -10000, -1));
        check("owners: a launcher names a profile of its user, not another user",
                decide(Owners.Caller.LAUNCHER, 0, 10, -1).equals("10")
                        && decide(Owners.Caller.LAUNCHER, 0, 12, -1).equals("refused"), "");
        check("owners: any other caller (another system uid process among them) asks for its own user only",
                decide(Owners.Caller.APP, 0, -10000, 7).equals("0") && decide(Owners.Caller.APP, 0, 10, 7)
                        .equals("refused") && decide(Owners.Caller.APP, 10, 10, 1_010_057).equals("10"), "");
        check("owners: shared only for SystemUI and the system server's own or SystemUI's work",
                Owners.shared(ss, -1, false) && Owners.shared(ss, 10_050, true) && !Owners.shared(ss, 10_066, false)
                        && Owners.shared(Owners.Caller.SYSTEMUI, -1, false)
                        && !Owners.shared(Owners.Caller.APP, -1, false)
                        && !Owners.shared(Owners.Caller.LAUNCHER, -1, false), "");
    }

    static void quotaParents() throws Exception {
        String a = QuotaLanes.of(0, "?gate:settings@1000/bytes", true, 1000, 1000);
        String b = QuotaLanes.of(10, "?gate:android@1000/media", true, 1000, 1000);
        check("gate UID parent survives display origin and source user changes", a.equals(b), a + " / " + b);
        check("another UID has a different gate quota parent", !a.equals(
                QuotaLanes.of(0, "?gate:settings@1000/bytes", true, 1000, 10100)), a);
        check("an untrusted caller cannot assert a gate delegate", !a.equals(
                QuotaLanes.of(0, "?gate:settings@1000/bytes", false, 10100, 1000)), a);
        Decoder d = new Decoder(new HostChecks.FakeVm());
        try {
            for (int i = 0; i < Decoder.MAX_ACTIVE_PER_LANE; i++) d.admit(a);
            check("gate labels share actual decoder admission", !d.admit(b), a + " / " + b);
            check("gate parent reserves the first live bytes", d.reserve(a, 24L << 20), a);
            check("gate labels share actual decoder byte quota", !d.reserve(b, 24L << 20), b);
        } finally {
            d.release(a, d.laneHeld(a));
            if (!a.equals(b)) d.release(b, d.laneHeld(b));
            for (int i = 0; i < Decoder.MAX_ACTIVE_PER_LANE; i++) d.leave(a);
            d.leave(b);
        }
    }

    // Per VM start: the users of its per-user content, and the lanes sent to it.
    static final Map<Integer, Set<Integer>> PER_USER = new TreeMap<>();
    static final Map<Integer, Set<String>> LANES = new TreeMap<>();

    /**
     * The user switching dialog shows user 12's icon (the system server's own work, shared) while user 0's per-user
     * content is decoded, in both orders. With its owner from Owners (12), the icon never goes into a VM start that
     * holds user 0's per-user content, and a start it went into takes no per-user content of user 0. Labelled as the
     * sender thread's user (0), as before the owner travelled with the request, it would share user 0's start.
     */
    static void bothDirections() throws Exception {
        java.util.concurrent.atomic.AtomicLong clock = new java.util.concurrent.atomic.AtomicLong(1000);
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
        Decoder.sAllSentForTest = (generation, r) -> {
            if (r.user == Decoder.ANY_USER) return;
            synchronized (OwnerChecks.class) {
                LANES.computeIfAbsent(generation, g -> new TreeSet<>()).add(r.lane);
                if (!r.shared) PER_USER.computeIfAbsent(generation, g -> new TreeSet<>()).add(r.user);
            }
        };
        Decoder.sLimits = HostChecks.NO_IDLE_RESTARTS;
        final int dialogOwner = Integer.parseInt(decide(Owners.Caller.SYSTEM_SERVER, 0, 12, -1));
        try {
            for (boolean dialogFirst : new boolean[] {false, true}) {
                synchronized (OwnerChecks.class) {
                    PER_USER.clear();
                    LANES.clear();
                }
                HostChecks.FakeVm vm = new HostChecks.FakeVm();
                vm.countStarts = true;
                vm.alwaysMade = () -> new IsolationChecks.SlowChannel(HostChecks.thumbOk(8, 8), 40);
                vm.smallAlwaysMade = () -> new IsolationChecks.SlowChannel(HostChecks.thumbOk(8, 8), 40);
                Decoder d = new Decoder(vm, c);
                int[] st = HostChecks.unset(4);
                List<Thread> threads = new ArrayList<>();
                for (int i = 0; i < 4; i++) {
                    final boolean dialog = (i == 0) == dialogFirst;
                    threads.add(request(d, new byte[] {(byte) i, 3}, dialog ? dialogOwner : 0, dialog,
                            dialog ? dialogOwner + "/?gate:android@1000/bytes" : "0/com.android.providers.media"
                                    + ".module", st, i));
                    Thread.sleep(10);
                }
                for (Thread t : threads) t.join(60000);
                String mixed = null;
                synchronized (OwnerChecks.class) {
                    for (Map.Entry<Integer, Set<Integer>> e : PER_USER.entrySet()) {
                        for (String lane : LANES.getOrDefault(e.getKey(), new TreeSet<>())) {
                            if (lane.contains("?gate:android") && e.getValue().contains(0)) {
                                mixed = "VM start " + e.getKey() + " per-user " + e.getValue() + " lanes "
                                        + LANES.get(e.getKey());
                            }
                        }
                    }
                }
                check("owners: the dialog's icon of user 12 and user 0's per-user content never share a VM start, "
                        + (dialogFirst ? "the icon first" : "the per-user content first"),
                        mixed == null && HostChecks.allOk(st) && dialogOwner == 12,
                        (mixed == null ? "" : mixed + ", ") + "statuses " + java.util.Arrays.toString(st)
                                + ", starts " + LANES);
            }
        } finally {
            ticker.interrupt();
            Decoder.sAllSentForTest = null;
            Decoder.sLimits = Decoder.DEFAULT_LIMITS;
        }
    }

    static Thread request(Decoder d, byte[] file, int user, boolean shared, String lane, int[] status, int at) {
        Thread t = new Thread(() -> {
            if (!d.reserve(lane, file.length)) {
                status[at] = -99;
                return;
            }
            Decoder.Request q = new Decoder.Request(GuestLink.OP_THUMBNAIL, 8, 8, file, file.length, file.length,
                    lane, true, HostChecks.FAR).forUser(user);
            Decoder.Request r = HostChecks.taken(d.run(shared ? q.sharedImage() : q));
            status[at] = r.status;
        });
        t.start();
        return t;
    }
}
