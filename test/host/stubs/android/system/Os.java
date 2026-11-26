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

package android.system;

import java.io.FileDescriptor;
import java.util.Map;
import java.util.WeakHashMap;

/**
 * Host checks only: the calls FdChannel makes, on files the checks make up (Os.file): their bytes, whether they are
 * regular files or pipes, a shared position, and whether fstat fails on them.
 */
public final class Os {
    private Os() {}

    public interface WriteObserver { void wrote(byte[] bytes, int offset, int length); }

    /** A made-up open file: what every descriptor of it shares. */
    public static final class File {
        final byte[] data;
        final boolean regular;
        public long position;
        public volatile boolean statFails;
        public int seals;
        public volatile Runnable beforeRead;
        public volatile WriteObserver afterWrite;

        File(byte[] data, boolean regular) {
            this.data = data;
            this.regular = regular;
        }
    }

    private static final Map<FileDescriptor, File> FILES = new WeakHashMap<>();

    /** A descriptor of a new made-up file. */
    public static synchronized FileDescriptor open(byte[] data, boolean regular) {
        FileDescriptor fd = new FileDescriptor();
        FILES.put(fd, new File(data, regular));
        return fd;
    }

    /** The made-up file behind a descriptor. */
    public static synchronized File file(FileDescriptor fd) {
        return FILES.get(fd);
    }

    /** One more descriptor of the same file (dup). */
    public static synchronized FileDescriptor dup(FileDescriptor fd) {
        FileDescriptor copy = new FileDescriptor();
        FILES.put(copy, FILES.get(fd));
        return copy;
    }

    private static File of(FileDescriptor fd, String call) throws ErrnoException {
        File f = file(fd);
        if (f == null) throw new ErrnoException(call, 9);
        return f;
    }

    public static byte[] getxattr(String path, String name) throws ErrnoException {
        throw new ErrnoException("getxattr unavailable in host checks", 5);
    }

    public static StructStat fstat(FileDescriptor fd) throws ErrnoException {
        File f = of(fd, "fstat");
        if (f.statFails) throw new ErrnoException("fstat", OsConstants.EIO);
        StructStat st = new StructStat();
        st.st_mode = f.regular ? OsConstants.S_IFREG | 0644 : OsConstants.S_IFIFO | 0600;
        st.st_size = f.regular ? f.data.length : 0;
        st.st_ino = System.identityHashCode(f);
        return st;
    }

    public static long lseek(FileDescriptor fd, long offset, int whence) throws ErrnoException {
        File f = of(fd, "lseek");
        if (!f.regular) throw new ErrnoException("lseek", 29);
        synchronized (f) {
            f.position = whence == OsConstants.SEEK_CUR ? f.position + offset : offset;
            return f.position;
        }
    }

    public static int pread(FileDescriptor fd, byte[] b, int off, int len, long at)
            throws ErrnoException, java.io.InterruptedIOException {
        File f = of(fd, "pread");
        if (!f.regular) throw new ErrnoException("pread", 29);
        if (at >= f.data.length) return 0;
        int n = (int) Math.min(len, f.data.length - at);
        System.arraycopy(f.data, (int) at, b, off, n);
        return n;
    }

    public static int read(FileDescriptor fd, byte[] b, int off, int len)
            throws ErrnoException, java.io.InterruptedIOException {
        File f = of(fd, "read");
        Runnable hook = f.beforeRead;
        if (hook != null) hook.run();
        synchronized (f) {
            if (f.position >= f.data.length) return 0;
            int n = (int) Math.min(len, f.data.length - f.position);
            System.arraycopy(f.data, (int) f.position, b, off, n);
            f.position += n;
            return n;
        }
    }

    public static int write(FileDescriptor fd, byte[] b, int off, int len)
            throws ErrnoException, java.io.InterruptedIOException {
        File f = of(fd, "write");
        WriteObserver observer = f.afterWrite;
        if (observer != null) observer.wrote(b, off, len);
        return len;
    }

    public static int poll(StructPollfd[] fds, int timeoutMs) throws ErrnoException {
        for (StructPollfd p : fds) p.revents = p.events;
        return fds.length;
    }

    public static int fcntlInt(FileDescriptor fd, int cmd, int arg) throws ErrnoException {
        File f = of(fd, "fcntl");
        return cmd == 1034 ? f.seals : 0;
    }
}
