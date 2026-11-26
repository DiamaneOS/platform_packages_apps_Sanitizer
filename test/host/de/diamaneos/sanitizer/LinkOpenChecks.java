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
import android.os.ParcelFileDescriptor;
import android.system.virtualmachine.VirtualMachine;
import java.util.*;

/** Descriptor custody before the link wrapper takes it. */
final class LinkOpenChecks {
    static void run() throws Exception {
        List<ParcelFileDescriptor> opened = new ArrayList<>();
        VirtualMachine platform = new VirtualMachine();
        platform.connector = port -> {
            ParcelFileDescriptor pfd = new ParcelFileDescriptor(new java.io.FileDescriptor());
            opened.add(pfd);
            return pfd;
        };
        GuestVm guest = new GuestVm(new android.content.Context(), null, null, 1, false,
                () -> platform, Runnable::run);
        try { guest.link(false, android.os.SystemClock.uptimeMillis() + 20); }
        catch (java.io.IOException expected) {}
        boolean closed = !opened.isEmpty();
        for (ParcelFileDescriptor pfd : opened) closed &= pfd.closes == 1;
        check("lifecycle: a failed descriptor wrapper returns every opened descriptor once", closed,
                "opened " + opened.size() + ", closes " + opened.stream().map(p -> p.closes).toList());
    }
}
