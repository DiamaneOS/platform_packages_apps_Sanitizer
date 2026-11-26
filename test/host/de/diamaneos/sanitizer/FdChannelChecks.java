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
import android.system.Os;

/**
 * Where FdChannel reads a caller's file from, on made-up files (the host stubs of android.system.Os): a regular file
 * from its start, a regular file moved from its start refused as OFFSET, a pipe as a stream, and a file whose type
 * cannot be told (fstat fails) refused as UNREADABLE on both ways a file is read, never read from where it stands.
 */
final class FdChannelChecks {
    private FdChannelChecks() {
    }

    static byte[] jpeg(int n) {
        byte[] f = new byte[n];
        f[0] = (byte) 0xff;
        f[1] = (byte) 0xd8;
        f[2] = (byte) 0xff;
        for (int i = 3; i < n; i++) f[i] = (byte) i;
        return f;
    }

    // A read of a made-up file as the service makes it: buffered (readInput), or streamed first (streamInput, which
    // hands anything it does not stream to readInput, as DecodeService.read does).
    static FdChannel.Input read(byte[] data, boolean regular, long at, boolean statFails, boolean stream,
            Decoder budget) throws Exception {
        java.io.FileDescriptor fd = Os.open(data, regular);
        Os.file(fd).position = at;
        Os.file(fd).statFails = statFails;
        FdChannel c = new FdChannel(new ParcelFileDescriptor(fd));
        long deadline = System.nanoTime() / 1000000 + 5000;
        FdChannel.Input in = stream ? c.streamInput(1024, 1 << 20, deadline, budget, "0/a") : null;
        if (in == null) in = c.readInput(1 << 20, false, deadline, budget, "0/a");
        if (in.status == FdChannel.Input.OK) budget.release("0/a", in.reserved);
        if (in.source != null) in.source.close();
        return in;
    }

    static void run() throws Exception {
        HostChecks.FakeVm vm = new HostChecks.FakeVm();
        Decoder budget = new Decoder(vm, () -> System.nanoTime() / 1000000);
        byte[] f = jpeg(4096);
        for (boolean stream : new boolean[] {false, true}) {
            String way = stream ? "streamed first" : "buffered";
            FdChannel.Input whole = read(f, true, 0, false, stream, budget);
            check("fd: a regular file at its start is read whole, " + way, whole.status == FdChannel.Input.OK
                    && whole.len == f.length && whole.data[3] == 3, "status " + whole.status + ", " + whole.len);
            FdChannel.Input moved = read(f, true, 100, false, stream, budget);
            check("fd: a regular file moved from its start is refused as OFFSET, " + way,
                    moved.status == FdChannel.Input.OFFSET, "status " + moved.status + ", " + moved.len + " bytes");
            FdChannel.Input unknown = read(f, true, 100, true, stream, budget);
            check("fd: a file whose type cannot be told is UNREADABLE, never read where it stands, " + way,
                    unknown.status == FdChannel.Input.UNREADABLE, "status " + unknown.status + ", " + unknown.len
                            + " bytes");
            FdChannel.Input pipe = read(f, false, 100, false, stream, budget);
            check("fd: a pipe is read as a stream from where it stands, " + way, pipe.status == FdChannel.Input.OK
                    && pipe.len == f.length - 100, "status " + pipe.status + ", " + pipe.len + " bytes");
        }
        check("fd: nothing held after the reads", budget.held() == 0, budget.held() + " bytes");
    }
}
