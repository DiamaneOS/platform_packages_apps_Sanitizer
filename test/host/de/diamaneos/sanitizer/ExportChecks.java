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

final class ExportChecks {
    static void run() throws Exception {
        final ExportDomains domains = new ExportDomains();
        final int a = domains.owner(10, ExportDomains.APK_ASSETS, "p:serial41");
        final int b = domains.owner(10, ExportDomains.APK_ASSETS, "q:serial41");
        final int parent = domains.owner(0, ExportDomains.APK_ASSETS, "p:serial0");
        final int item = domains.owner(10, ExportDomains.SHORTCUT_ITEM, "p/id/to10001/serial41");
        final int recipient = domains.owner(10, ExportDomains.SHORTCUT_ITEM, "p/id/to10002/serial41");
        check("exports: private input and reusable APK domains differ", a > Owners.SYSTEM_OWN, "domain " + a);
        check("exports: packages and users never share a domain", a != b && a != parent, "partitioned");
        check("exports: item recipients never share a domain", item != recipient && item != a, "partitioned");
        check("exports: same admitted identity reuses its compatible domain",
                a == domains.owner(10, ExportDomains.APK_ASSETS, "p:serial41"), "reused");
        check("exports: a system uid app cannot assert a domain",
                !ExportDomains.special(false, ExportDomains.APK_ASSETS), "refused");
        check("exports: only reserved server markers select domains",
                ExportDomains.special(true, ExportDomains.APK_ASSETS)
                        && ExportDomains.special(true, ExportDomains.SHORTCUT_ITEM)
                        && !ExportDomains.special(true, -1), "bounded markers");
        // No caller makes a '?shortcut:' lane: such a name is an ordinary named lane of its user, never one bucket
        // shared across users.
        check("lanes: a '?shortcut:' name stays a lane of its user",
                QuotaLanes.of(10, "?shortcut:p/41", true, 1000, ExportDomains.SHORTCUT_ITEM).equals("10/?shortcut:p/41")
                        && !QuotaLanes.of(10, "?shortcut:p/41", true, 1000, ExportDomains.SHORTCUT_ITEM)
                                .equals(QuotaLanes.of(11, "?shortcut:p/41", true, 1000, ExportDomains.SHORTCUT_ITEM)),
                QuotaLanes.of(10, "?shortcut:p/41", true, 1000, ExportDomains.SHORTCUT_ITEM));
        for (int i = 0; i < 1100; i++) {
            domains.owner(10, ExportDomains.APK_ASSETS, "evict" + i);
        }
        check("exports: eviction never recycles a domain with prior pixels",
                a != domains.owner(10, ExportDomains.APK_ASSETS, "p:serial41"), "new domain");
        actualRuns();
    }

    private static void actualRuns() throws Exception {
        final java.util.concurrent.atomic.AtomicLong clock = new java.util.concurrent.atomic.AtomicLong(1);
        final Thread ticker = new Thread(() -> {
            try {
                for (;;) {
                    Thread.sleep(5);
                    clock.addAndGet(50);
                }
            } catch (InterruptedException done) {
                Thread.currentThread().interrupt();
            }
        });
        ticker.setDaemon(true);
        ticker.start();
        final java.util.Map<Integer, Integer> starts = new java.util.HashMap<>();
        Decoder.sAllSentForTest = (generation, request) -> {
            if (request.user == Decoder.ANY_USER) return;
            synchronized (starts) {
                final int bit = request.lane.startsWith("private") ? 1 : 2;
                starts.merge(generation, bit, (before, next) -> before | next);
            }
        };
        Decoder.sLimits = HostChecks.NO_IDLE_RESTARTS;
        try {
            final HostChecks.FakeVm vm = new HostChecks.FakeVm();
            vm.countStarts = true;
            // A VM that answers its warm-up ping, as the real one does: an export run's end warms the next start up.
            vm.alwaysMade = () -> new SlowOpChannel(HostChecks.thumbOk(8, 8), 10);
            vm.smallAlwaysMade = () -> new SlowOpChannel(HostChecks.thumbOk(8, 8), 10);
            final Decoder decoder = new Decoder(vm, clock::get);
            final int first = decoder.exportOwner(10, ExportDomains.APK_ASSETS, "first:serial41");
            final int next = decoder.exportOwner(10, ExportDomains.APK_ASSETS, "next:serial41");
            check("exports: surviving Decoder keeps distinct and stable identities",
                    first != next && first == decoder.exportOwner(10, ExportDomains.APK_ASSETS, "first:serial41"),
                    "distinct and stable");
            final int[] status = HostChecks.unset(4);
            OwnerChecks.request(decoder, new byte[] {1, 2}, 10, false, "private-work", status, 0).join(60000);
            OwnerChecks.request(decoder, new byte[] {3, 4}, decoder.exportOwner(10, ExportDomains.APK_ASSETS,
                    "p:serial41"), false, "assets-work", status, 1).join(60000);
            OwnerChecks.request(decoder, new byte[] {5, 6}, decoder.exportOwner(0, ExportDomains.APK_ASSETS,
                    "p:serial0"), false, "assets-personal", status, 2).join(60000);
            OwnerChecks.request(decoder, new byte[] {7, 8}, decoder.exportOwner(10, ExportDomains.APK_ASSETS,
                    "staged:/data/app/vmdl1.tmp/base.apk:installer:p:serial41"), false,
                    "staged-work", status, 3).join(60000);
            final boolean separate;
            synchronized (starts) {
                separate = !starts.containsValue(3);
            }
            check("exports: real Decoder never sends reusable pixels in the private fixture run",
                    separate && HostChecks.allOk(status), "starts " + starts + " status "
                            + java.util.Arrays.toString(status));
        } finally {
            ticker.interrupt();
            Decoder.sAllSentForTest = null;
            Decoder.sLimits = Decoder.DEFAULT_LIMITS;
        }
    }

    /** A link that answers after a pause: a ping as a ping, anything else with its reply. */
    static final class SlowOpChannel implements GuestLink.Channel {
        private final HostChecks.OpChannel mInner;
        private final long mMillis;
        private boolean mWaited;

        SlowOpChannel(byte[] reply, long millis) {
            mInner = new HostChecks.OpChannel(reply);
            mMillis = millis;
        }

        @Override
        public int read(byte[] b, int off, int len, long deadline) throws java.io.IOException {
            if (!mWaited) {
                mWaited = true;
                try {
                    Thread.sleep(mMillis);
                } catch (InterruptedException e) {
                    throw new java.io.InterruptedIOException();
                }
            }
            return mInner.read(b, off, len, deadline);
        }

        @Override
        public void write(byte[] b, int off, int len, long deadline) {
            mInner.write(b, off, len, deadline);
        }

        @Override public void close() {}
    }
}
