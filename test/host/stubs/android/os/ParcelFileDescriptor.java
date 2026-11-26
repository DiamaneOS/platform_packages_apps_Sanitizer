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

package android.os;

import java.io.Closeable;
import java.io.FileDescriptor;
import java.io.IOException;

/** Host checks only: a ParcelFileDescriptor over a made-up file of android.system.Os. */
public class ParcelFileDescriptor implements Closeable {
    private final FileDescriptor mFd;
    public volatile int closes;

    public ParcelFileDescriptor(FileDescriptor fd) {
        mFd = fd;
    }

    public FileDescriptor getFileDescriptor() {
        return mFd;
    }

    public static ParcelFileDescriptor dup(FileDescriptor fd) throws IOException {
        return new ParcelFileDescriptor(android.system.Os.dup(fd));
    }

    @Override
    public synchronized void close() throws IOException {
        closes++;
    }
}
