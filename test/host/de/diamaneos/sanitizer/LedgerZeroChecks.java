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

/** Final cleanup requires a zero ledger, beyond equality of two leaking totals. */
final class LedgerZeroChecks {
    static void run() throws Exception {
        HostChecks.FakeVm vm = new HostChecks.FakeVm();
        vm.lanes = true; vm.always = vm.smallAlways = HostChecks.thumbOk(8, 8);
        Decoder decoder = new Decoder(vm);
        java.util.concurrent.atomic.AtomicBoolean armed = new java.util.concurrent.atomic.AtomicBoolean(true);
        Decoder.sReleaseForTest = () -> { if (armed.getAndSet(false)) throw new OutOfMemoryError("return ledger"); };
        try {
            byte[] bytes = {7, 89};
            decoder.reserve("0/ledger", bytes.length);
            HostChecks.taken(decoder.run(new Decoder.Request(GuestLink.OP_THUMBNAIL, 8, 8, bytes, bytes.length,
                    bytes.length, "0/ledger", true, android.os.SystemClock.uptimeMillis() + 2000).forUser(0)));
        } finally { Decoder.sReleaseForTest = null; }
        decoder.clearCache();
        check("lifecycle: a cleanup fault returns the whole input ledger", !armed.get() && decoder.held() == 0,
                "fault " + !armed.get() + ", held " + decoder.held());
    }
}
