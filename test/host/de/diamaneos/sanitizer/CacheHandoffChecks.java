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

/** An exception while closing a cached input must not lose the caller's pixel reference. */
final class CacheHandoffChecks {
    static void run() throws Exception {
        HostChecks.FakeVm vm = new HostChecks.FakeVm();
        vm.always = HostChecks.thumbOk(8, 8);
        Decoder d = new Decoder(vm);
        byte[] bytes = {17, 91};
        d.reserve("0/cache-close", bytes.length);
        HostChecks.taken(d.run(new Decoder.Request(GuestLink.OP_THUMBNAIL, 8, 8, bytes, bytes.length,
                bytes.length, "0/cache-close", true, android.os.SystemClock.uptimeMillis() + 2000).forUser(0)));
        Decoder.Request cached = new Decoder.Request(GuestLink.OP_THUMBNAIL, 8, 8, null, bytes.length,
                bytes.length, "0/cache-close", true, Long.MAX_VALUE).forUser(0);
        cached.digest = ResultCache.digest(bytes, bytes.length);
        cached.source = new Decoder.StreamedSource() {
            public long length() { return bytes.length; }
            public void readFully(byte[] b, int off, int n, long deadline) {}
            public void rewind() {}
            public byte[] sentDigest() { return null; }
            public void close() { throw new OutOfMemoryError("source close after cache hit"); }
        };
        d.reserve(cached.lane, bytes.length);
        boolean failed = false;
        try { d.run(cached); } catch (OutOfMemoryError expected) { failed = true; }
        d.clearCache();
        check("lifecycle: failed cached-input cleanup returns the undelivered pixel reference",
                failed && d.held() == 0, "fault " + failed + ", held " + d.held());
        cached.releaseCharge();
    }
}
