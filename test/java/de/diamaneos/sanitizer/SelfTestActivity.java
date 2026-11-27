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

import android.app.Activity;
import android.content.ComponentName;
import android.content.Intent;
import android.content.ServiceConnection;
import android.content.pm.ResolveInfo;
import android.graphics.Bitmap;
import android.graphics.Gainmap;
import android.graphics.ImageDecoder;
import android.os.Bundle;
import android.os.IBinder;
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;
import android.system.Os;
import android.system.OsConstants;
import android.util.Log;

import java.io.File;
import java.io.FileDescriptor;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import de.diamaneos.sanitizer.decode.DecodeChecks;
import de.diamaneos.sanitizer.decode.DecodeRequest;
import de.diamaneos.sanitizer.decode.Frames;
import de.diamaneos.sanitizer.decode.IDecodeService;
import de.diamaneos.sanitizer.decode.ImageInfo;
import de.diamaneos.sanitizer.decode.Thumbnail;

/**
 * Test builds only. Runs the decode service's checks and logs one line per check under the tag DecoderSelfTest, then
 * "DONE pass=N fail=M". Modes (intent extra "mode"): "host" runs only the checks without a VM (the hostile guest stub
 * and the scheduler), "all" adds the VM checks (memory sizes, timings, the lockdown hooks, failing closed) and the
 * same service through binder, resolved by its action like MediaProvider binds it. "fds" checks only that the
 * service closes a request's descriptor on every way out, through binder, no VM needed. "prepare" only makes the
 * images folder below and logs "READY" and its path.
 * The optional "functional" flag with "host" checks the authenticated product guest and Binder service.
 * All six functional images are required and a skipped check fails this route.
 *
 * <p>The VM's kernel and initramfs (signed with the test key that test builds' pvmfw trusts) are pushed to
 * /data/local/tmp/decoder-vm/, whose label the VM manager accepts, and the test images to this app's external files
 * directory under images/.
 */
public class SelfTestActivity extends Activity {
    private static final String TAG = "DecoderSelfTest";
    private int mPass;
    private int mFail;

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        String mode = getIntent().getStringExtra("mode");
        if ("prepare".equals(mode)) {
            // This app makes its own external files folder (the system gives it to the app's uid), so the test images
            // pushed into it afterwards are the app's to read. A folder made from adb belongs to adb's user.
            File images = new File(getExternalFilesDir(null), "images");
            log((images.isDirectory() || images.mkdirs()) && images.canRead() ? "READY " + images
                    : "NOT READY " + images);
            finish();
            return;
        }
        new Thread(() -> {
            try {
                if ("fds".equals(mode)) {
                    descriptorChecks();
                    log("DONE pass=" + mPass + " fail=" + mFail);
                    return;
                }
                if ("ping".equals(mode)) {
                    productPing();
                } else {
                    hostChecks();
                    if ("host".equals(mode) && getIntent().getBooleanExtra("functional", false)) {
                        functionalChecks();
                    } else if (!"host".equals(mode)) vmChecks();
                }
            } catch (Throwable t) {
                fail("crash", Log.getStackTraceString(t));
            }
            log("DONE pass=" + mPass + " fail=" + mFail);
        }, "selftest").start();
    }

    private static void log(String s) {
        Log.i(TAG, s);
    }

    private void pass(String what, String detail) {
        if (getIntent().getBooleanExtra("functional", false) && detail.startsWith("skipped")) {
            fail(what, "required functional check " + detail);
            return;
        }
        mPass++;
        log("PASS " + what + (detail.isEmpty() ? "" : ": " + detail));
    }

    private void fail(String what, String detail) {
        mFail++;
        log("FAIL " + what + (detail.isEmpty() ? "" : ": " + detail));
    }

    // --- The hostile guest stub: a scripted server on a socket pair plays a broken or malicious VM ----------------

    private interface Script {
        void serve(FileDescriptor fd) throws Exception;
    }

    private static void writeAll(FileDescriptor fd, byte[] b) throws Exception {
        int off = 0;
        while (off < b.length) off += Os.write(fd, b, off, b.length - off);
    }

    private static void readRequest(FileDescriptor fd) throws Exception {
        byte[] h = new byte[GuestLink.HEADER_BYTES];
        int got = 0;
        while (got < h.length) {
            int k = Os.read(fd, h, got, h.length - got);
            if (k <= 0) return;
            got += k;
        }
        int len = ByteBuffer.wrap(h).order(ByteOrder.LITTLE_ENDIAN).getInt(16);
        byte[] skip = new byte[65536];
        while (len > 0) {
            int k = Os.read(fd, skip, 0, Math.min(len, skip.length));
            if (k <= 0) return;
            len -= k;
        }
    }

    private static byte[] reply(int magic, int status, int format, int w, int h, int extra, int payload) {
        return ByteBuffer.allocate(32).order(ByteOrder.LITTLE_ENDIAN).putInt(magic).putInt(status).putInt(format)
                .putInt(w).putInt(h).putInt(extra).putInt(payload).putInt(0).array();
    }

    private static byte[] end(int magic, int status) {
        return ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putInt(magic).putInt(status).array();
    }

    private static byte[] cat(byte[]... parts) {
        int n = 0;
        for (byte[] p : parts) n += p.length;
        ByteBuffer b = ByteBuffer.allocate(n);
        for (byte[] p : parts) b.put(p);
        return b.array();
    }

    /** Runs one call against a scripted VM. Returns the answer, or the exception it threw. */
    private Object stub(Script script, int op, long deadlineMillis) throws Exception {
        FileDescriptor ours = new FileDescriptor(), theirs = new FileDescriptor();
        Os.socketpair(OsConstants.AF_UNIX, OsConstants.SOCK_STREAM, 0, ours, theirs);
        Thread server = new Thread(() -> {
            try {
                readRequest(theirs);
                script.serve(theirs);
            } catch (Exception ignored) {
                // the client may close first
            } finally {
                try {
                    Os.close(theirs);
                } catch (Exception ignored) {
                    // already closed
                }
            }
        });
        server.start();
        GuestLink link = new GuestLink(new FdChannel(ParcelFileDescriptor.dup(ours)), false);
        Os.close(ours);
        long deadline = SystemClock.uptimeMillis() + deadlineMillis;
        byte[] file = {(byte) 0xff, (byte) 0xd8, (byte) 0xff, 0};
        try {
            switch (op) {
                case GuestLink.OP_THUMBNAIL: return link.thumbnail(file, file.length, 2, 1, deadline); // a 2x1 box
                default: return link.probe(file, file.length, deadline);
            }
        } catch (IOException e) {
            return e;
        } finally {
            link.close();
            server.join(5000);
        }
    }

    private void expectRefused(String what, Script script, int op) throws Exception {
        long t0 = SystemClock.uptimeMillis();
        Object r = stub(script, op, 2000);
        long ms = SystemClock.uptimeMillis() - t0;
        if (r instanceof GuestLink.ProtocolException && ms < 3000) {
            pass("stub " + what, ((Exception) r).getMessage() + ", " + ms + " ms");
        } else {
            fail("stub " + what, String.valueOf(r) + ", " + ms + " ms");
        }
    }

    private void hostChecks() throws Exception {
        int R = GuestLink.REPLY_MAGIC, E = GuestLink.END_MAGIC;
        byte[] px = {1, 2, 3, 4, 5, 6, 7, 8}; // 2x1, channels below alpha
        // Positive controls first: a correct VM is accepted.
        Object ok = stub(fd -> writeAll(fd, cat(reply(R, 0, 1, 2, 1, 0, 8), px, end(E, 0))), GuestLink.OP_THUMBNAIL,
                2000);
        if (ok instanceof GuestLink.Answer && ((GuestLink.Answer) ok).pixels.length == 8) {
            pass("stub control thumbnail", "");
        } else {
            fail("stub control thumbnail", String.valueOf(ok));
        }

        expectRefused("wrong magic", fd -> writeAll(fd, cat(reply(0x41414141, 0, 1, 2, 1, 0, 8), px, end(E, 0))),
                GuestLink.OP_THUMBNAIL);
        expectRefused("larger than asked", fd -> writeAll(fd, cat(reply(R, 0, 1, 3, 1, 0, 12), new byte[12],
                end(E, 0))), GuestLink.OP_THUMBNAIL);
        expectRefused("length not w*h*4", fd -> writeAll(fd, cat(reply(R, 0, 1, 2, 1, 0, 12), new byte[12],
                end(E, 0))), GuestLink.OP_THUMBNAIL);
        expectRefused("huge length", fd -> writeAll(fd, reply(R, 0, 1, 2, 1, 0, Integer.MAX_VALUE)),
                GuestLink.OP_THUMBNAIL);
        expectRefused("colour above alpha", fd -> writeAll(fd, cat(reply(R, 0, 1, 2, 1, 0, 8),
                new byte[] {9, 0, 0, 1, 0, 0, 0, 0}, end(E, 0))), GuestLink.OP_THUMBNAIL);
        expectRefused("rotation 45", fd -> writeAll(fd, cat(reply(R, 0, 1, 2, 1, 45, 8), px, end(E, 0))),
                GuestLink.OP_THUMBNAIL);
        expectRefused("no trailer", fd -> writeAll(fd, cat(reply(R, 0, 1, 2, 1, 0, 8), px)), GuestLink.OP_THUMBNAIL);
        // After pixels a trailer may say INVALID, INTERNAL or BUSY (a late failure, accepted below), never
        // UNSUPPORTED and nothing unknown.
        expectRefused("trailer status", fd -> writeAll(fd, cat(reply(R, 0, 1, 2, 1, 0, 8), px, end(E, 2))),
                GuestLink.OP_THUMBNAIL);
        expectRefused("trailer status unknown", fd -> writeAll(fd, cat(reply(R, 0, 1, 2, 1, 0, 8), px, end(E, 9))),
                GuestLink.OP_THUMBNAIL);
        expectRefused("cut pixels", fd -> writeAll(fd, cat(reply(R, 0, 1, 2, 1, 0, 8), new byte[5])),
                GuestLink.OP_THUMBNAIL);
        expectRefused("slow drip", fd -> {
            byte[] all = cat(reply(R, 0, 1, 2, 1, 0, 8), px, end(E, 0));
            for (byte b : all) {
                writeAll(fd, new byte[] {b});
                SystemClock.sleep(400);
            }
        }, GuestLink.OP_THUMBNAIL);
        expectRefused("unknown status", fd -> writeAll(fd, cat(reply(R, 9, 0, 0, 0, 0, 0), end(E, 9))),
                GuestLink.OP_PROBE);
        expectRefused("failure with values", fd -> writeAll(fd, cat(reply(R, 3, 1, 5, 5, 0, 0), end(E, 3))),
                GuestLink.OP_PROBE);
        expectRefused("probe payload", fd -> writeAll(fd, cat(reply(R, 0, 1, 5, 5, 0, 4), new byte[4], end(E, 0))),
                GuestLink.OP_PROBE);
        // The contract's formats are 1 to 10 (ICO is 9, WBMP 10): 0 and 11 are not formats.
        expectRefused("format 0", fd -> writeAll(fd, cat(reply(R, 0, 0, 5, 5, 0, 0), end(E, 0))), GuestLink.OP_PROBE);
        expectRefused("format 11", fd -> writeAll(fd, cat(reply(R, 0, 11, 5, 5, 0, 0), end(E, 0))), GuestLink.OP_PROBE);

        // A worker that failed after its header: zeros for the promised length, then INVALID. A clean verdict.
        Object late = stub(fd -> writeAll(fd, cat(reply(R, 0, 1, 2, 1, 0, 8), new byte[8], end(E, 3))),
                GuestLink.OP_THUMBNAIL, 2000);
        if (late instanceof GuestLink.Answer && ((GuestLink.Answer) late).status == GuestLink.INVALID
                && ((GuestLink.Answer) late).pixels == null) {
            pass("stub late failure is a clean INVALID", "");
        } else {
            fail("stub late failure is a clean INVALID", String.valueOf(late));
        }
        // A worker the VM stopped for a reason outside the file, after its header or before: BUSY, never a strike.
        Object lateBusy = stub(fd -> writeAll(fd, cat(reply(R, 0, 1, 2, 1, 0, 8), px, end(E, GuestLink.BUSY))),
                GuestLink.OP_THUMBNAIL, 2000);
        Object busy = stub(fd -> writeAll(fd, cat(reply(R, GuestLink.BUSY, 0, 0, 0, 0, 0), end(E, GuestLink.BUSY))),
                GuestLink.OP_PROBE, 2000);
        if (lateBusy instanceof GuestLink.Answer && ((GuestLink.Answer) lateBusy).status == GuestLink.BUSY
                && ((GuestLink.Answer) lateBusy).pixels == null && busy instanceof GuestLink.Answer
                && ((GuestLink.Answer) busy).status == GuestLink.BUSY) {
            pass("stub busy is a clean answer", "");
        } else {
            fail("stub busy is a clean answer", lateBusy + " / " + busy);
        }
        // Turned by 90 degrees, a stored 1x2 result fits the 2x1 box as shown, and a stored 2x1 one does not.
        Object turned = stub(fd -> writeAll(fd, cat(reply(R, 0, 1, 1, 2, 90, 8), px, end(E, 0))),
                GuestLink.OP_THUMBNAIL, 2000);
        if (turned instanceof GuestLink.Answer && ((GuestLink.Answer) turned).status == GuestLink.OK) {
            pass("stub turned box accepted", "");
        } else {
            fail("stub turned box accepted", String.valueOf(turned));
        }
        expectRefused("turned box too tall", fd -> writeAll(fd, cat(reply(R, 0, 1, 1, 3, 90, 12), new byte[12],
                end(E, 0))), GuestLink.OP_THUMBNAIL);
        expectRefused("turned box unturned size", fd -> writeAll(fd, cat(reply(R, 0, 1, 2, 1, 90, 8), px,
                end(E, 0))), GuestLink.OP_THUMBNAIL);
        expectRefused("animated JPEG", fd -> writeAll(fd, cat(reply(R, 0, 1, 5, 5, 1, 0), end(E, 0))),
                GuestLink.OP_PROBE);

        // Random replies: every one must be refused or fully checked, never crash, never pass the deadline.
        Random rnd = new Random(20261117);
        int refused = 0, accepted = 0, bad = 0;
        long worst = 0;
        for (int i = 0; i < 300; i++) {
            byte[] junk = new byte[rnd.nextInt(2100)];
            rnd.nextBytes(junk);
            if (rnd.nextBoolean() && junk.length >= 32) System.arraycopy(reply(R, 0, 1, 2, 1, 0, 8), 0, junk, 0, 28);
            long t0 = SystemClock.uptimeMillis();
            Object r = stub(fd -> writeAll(fd, junk), GuestLink.OP_THUMBNAIL, 1500);
            worst = Math.max(worst, SystemClock.uptimeMillis() - t0);
            if (r instanceof GuestLink.ProtocolException) {
                refused++;
            } else if (r instanceof GuestLink.Answer) {
                accepted++;
            } else {
                bad++;
            }
        }
        if (bad == 0 && worst < 2500) {
            pass("stub random replies", refused + " refused, " + accepted + " accepted, worst " + worst + " ms");
        } else {
            fail("stub random replies", bad + " unexpected, worst " + worst + " ms");
        }

        schedulerChecks();
        offsetChecks();
    }

    // A budget for FdChannel's reads, with no VM behind it.
    private static Decoder budgetOnly() {
        return new Decoder(new Decoder.Vm() {
            @Override public int generation() { return 0; }
            @Override public Decoder.Connection link(boolean small, long deadline) throws IOException {
                throw new IOException("no VM in this check");
            }
            @Override public void stop() {}
            @Override public void stop(int generation) {}
            @Override public boolean isRunning() { return false; }
            @Override public void dropLink(boolean small, Decoder.Connection connection) {}
            @Override public boolean lanes() { return false; }
            @Override public String cpus() { return "0"; }
            @Override public String lastError() { return ""; }
            @Override public boolean heldDown() { return false; }
            @Override public boolean endedOnItsOwn(int generation, long waitMillis) { return false; }
        });
    }

    // One rule for a regular file's descriptor, on both ways a file is read: from its start, the whole file, and a
    // descriptor moved away from the start is refused as OFFSET, never read from where it stands.
    private void offsetChecks() throws Exception {
        Decoder budget = budgetOnly();
        File f = new File(getCacheDir(), "offset-check.jpg");
        byte[] jpeg = new byte[4096];
        jpeg[0] = (byte) 0xff;
        jpeg[1] = (byte) 0xd8;
        jpeg[2] = (byte) 0xff;
        Files.write(f.toPath(), jpeg);
        long deadline = SystemClock.uptimeMillis() + 5000;
        try {
            FdChannel at0 = new FdChannel(ParcelFileDescriptor.open(f, ParcelFileDescriptor.MODE_READ_ONLY));
            FdChannel.Input whole = at0.readInput(8192, false, deadline, budget, "selftest");
            at0.close();
            if (whole.status == FdChannel.Input.OK) budget.release("selftest", whole.reserved);
            if (whole.status == FdChannel.Input.OK && whole.len == jpeg.length) {
                pass("offset: a file at its start is read whole", "");
            } else {
                fail("offset: a file at its start is read whole", "status " + whole.status + ", " + whole.len);
            }
            for (int stream = 0; stream < 2; stream++) {
                String what = stream == 1 ? "streamed" : "buffered";
                ParcelFileDescriptor pfd = ParcelFileDescriptor.open(f, ParcelFileDescriptor.MODE_READ_ONLY);
                Os.lseek(pfd.getFileDescriptor(), 100, OsConstants.SEEK_SET);
                FdChannel moved = new FdChannel(pfd);
                // Streamed: a file above the buffered size given here (1 KiB), as a large photo is above 32 MiB.
                FdChannel.Input in = stream == 1 ? moved.streamInput(1024, 1 << 20, deadline, budget, "selftest")
                        : moved.readInput(8192, false, deadline, budget, "selftest");
                if (in != null && in.status == FdChannel.Input.OK) {
                    budget.release("selftest", in.reserved);
                    if (in.source != null) in.source.close();
                }
                moved.close();
                if (in != null && in.status == FdChannel.Input.OFFSET) {
                    pass("offset: a " + what + " file moved from its start is refused", "status " + in.status);
                } else {
                    fail("offset: a " + what + " file moved from its start is refused", in == null ? "not read"
                            : "status " + in.status + ", " + in.len + " bytes");
                }
            }
            if (budget.held() == 0) {
                pass("offset: nothing held after the reads", "");
            } else {
                fail("offset: nothing held after the reads", budget.held() + " bytes");
            }
        } finally {
            f.delete();
        }
    }

    private void schedulerChecks() throws Exception {
        Scheduler s = new Scheduler();
        List<Scheduler.Job> a = new ArrayList<>();
        int accepted = 0;
        for (int i = 0; i < 40; i++) {
            Scheduler.Job j = new Scheduler.Job("flooder", false, 1000) {
                @Override void run() {}
            };
            if (s.offer(j)) accepted++;
            a.add(j);
        }
        Scheduler.Job other = new Scheduler.Job("other", false, 1000) {
            @Override void run() {}
        };
        Scheduler.Job urgent = new Scheduler.Job("flooder", true, 1000) {
            @Override void run() {}
        };
        boolean otherIn = s.offer(other);
        boolean urgentIn = s.offer(urgent); // the flooder's lane is full: refused even when urgent
        Scheduler.Job first = s.take();
        Scheduler.Job second = s.take();
        boolean ok = accepted == Scheduler.MAX_PER_LANE && otherIn && !urgentIn && first == a.get(0)
                && second == other;
        Scheduler s2 = new Scheduler();
        Scheduler.Job bg = new Scheduler.Job("x", false, 1000) {
            @Override void run() {}
        };
        Scheduler.Job fg = new Scheduler.Job("y", true, 1000) {
            @Override void run() {}
        };
        s2.offer(bg);
        s2.offer(fg);
        ok &= s2.take() == fg;
        if (ok) {
            pass("scheduler lanes", "flood capped at " + accepted + ", other lane served second, user first");
        } else {
            fail("scheduler lanes", "accepted " + accepted + " other " + otherIn + " urgent " + urgentIn);
        }
    }

    // --- Against the real VM --------------------------------------------------------------------------------------

    private void functionalChecks() throws Exception {
        final File images = new File(getExternalFilesDir(null), "images");
        for (String name : new String[] {"photo12.jpg", "photo12-rot90.jpg", "exif-seed.jpg",
                "p3-chart.jpg", "anim.gif", "ultrahdr.jpg"}) {
            final File image = new File(images, name);
            if (!image.isFile() || !image.canRead() || image.length() == 0) {
                fail("functional fixture", name);
                return;
            }
        }
        productPing();
        binderChecks(images);
        log("FUNCTIONAL complete");
    }

    private byte[] read(File f) throws IOException {
        return Files.readAllBytes(f.toPath());
    }

    // A request through the decoder. The answer's pixels go back to the budget at once (the checks only look at them).
    private Decoder.Request call(Decoder d, int op, int a, int b, byte[] file, long millis) {
        Decoder.Request r = d.run(new Decoder.Request(op, a, b, file, file == null ? 0 : file.length, 0, "selftest",
                true, SystemClock.uptimeMillis() + millis).forUser(Decoder.ANY_USER));
        r.releaseCharge();
        return r;
    }

    /** Admission control only: the authenticated product images carry no self-test hooks. */
    private void productPing() {
        GuestVm vm = new GuestVm(this, DecoderApp.VM_KERNEL, DecoderApp.VM_INITRD,
                TEST_VM_MIB << 20, true);
        Decoder decoder = new Decoder(vm);
        final long start = SystemClock.uptimeMillis();
        try {
            Decoder.Request ping = call(decoder, GuestLink.OP_PING, 0, 0, null, 60000);
            if (ping.status == GuestLink.OK) {
                pass("authenticated product ping " + TEST_VM_MIB + " MiB",
                        "status 0 after " + (SystemClock.uptimeMillis() - start) + " ms");
            } else {
                fail("authenticated product ping " + TEST_VM_MIB + " MiB",
                        "status " + ping.status + " after " + (SystemClock.uptimeMillis() - start) + " ms");
            }
        } finally {
            vm.stop();
        }
    }

    private void vmChecks() throws Exception {
        File base = getExternalFilesDir(null);
        File source = TestApp.testImages();
        File images = new File(base, "images");
        File[] files = images.listFiles();
        if (files == null || files.length == 0) {
            fail("vm images", "none in " + images);
            return;
        }
        java.util.Arrays.sort(files);
        boolean checked = false;
        for (long mib : new long[] {TEST_VM_MIB}) {
            GuestVm vm = new GuestVm(this, new File(source, "kernel"), new File(source, "initrd.img"),
                    mib << 20, true);
            Decoder d = new Decoder(vm);
            long t0 = SystemClock.uptimeMillis();
            Decoder.Request ping = call(d, GuestLink.OP_PING, 0, 0, null, 60000);
            long startMs = SystemClock.uptimeMillis() - t0;
            if (ping.status != GuestLink.OK) {
                fail("vm " + mib + " MiB start", "status " + ping.status + " after " + startMs + " ms");
                vm.stop();
                continue;
            }
            pass("vm " + mib + " MiB start", startMs + " ms to the first answer");
            for (File f : files) {
                byte[] bytes = read(f);
                for (int box : new int[] {256, 1080}) {
                    d.clearCache();
                    long s0 = SystemClock.uptimeMillis();
                    Decoder.Request r = call(d, GuestLink.OP_THUMBNAIL, box, box, bytes, 40000);
                    long ms = SystemClock.uptimeMillis() - s0;
                    String what = "vm " + mib + " MiB thumb " + box + " " + f.getName();
                    String detail = (r.answer != null && r.answer.pixels != null
                            ? r.answer.width + "x" + r.answer.height + " rot " + r.answer.extra : "status " + r.status)
                            + ", " + ms + " ms, " + bytes.length + " bytes";
                    if (r.status == GuestLink.OK) pass(what, detail); else fail(what, detail);
                }
                // The cache: the same file again costs no VM time.
                Decoder.Request first = call(d, GuestLink.OP_PROBE, 0, 0, bytes, 20000);
                long c0 = SystemClock.uptimeMillis();
                Decoder.Request again = call(d, GuestLink.OP_PROBE, 0, 0, bytes, 20000);
                long cms = SystemClock.uptimeMillis() - c0;
                if (again.status == first.status && cms < 200) {
                    pass("vm " + mib + " MiB cache " + f.getName(), cms + " ms");
                } else {
                    fail("vm " + mib + " MiB cache " + f.getName(), cms + " ms");
                }
            }
            securityChecks(vm, d, images, files, source);
            checked = true;
            vm.stop();
        }
        // The lockdown, leak and fail-closed checks never pass unchecked: without a test VM they fail.
        if (!checked) {
            fail("lockdown, leak and fail-closed checks", "not run: the test VM did not start");
        }
        binderChecks(images);
    }

    /**
     * The test VM's size is 68 MiB, the least the VM program serves at. The exact platform test helper has its own
     * VM manager on debuggable builds and uses the existing pool and ordinary block route. One test VM at a time.
     */
    private static final long TEST_VM_MIB = 68;

    private void securityChecks(GuestVm vm, Decoder d, File images, File[] files, File source) throws Exception {
        lockdownChecks(d);
        leakChecks(d, images);
        failClosedChecks(vm, d, read(files[0]), source);
    }

    // --- Through the real binder service, as MediaProvider calls it ----------------------------------------------

    private IDecodeService bind() throws Exception {
        // The real decode service (its VM from the pool), not a copy in this app: a test VM of the service's size
        // here would need memory the phone may not have in one piece.
        Intent intent = new Intent("de.diamaneos.sanitizer.action.DECODE").setPackage(SERVICE_PACKAGE);
        List<ResolveInfo> found = getPackageManager().queryIntentServices(intent, 0);
        if (found.size() == 1) {
            pass("binder action resolves", found.get(0).serviceInfo.name);
        } else {
            fail("binder action resolves", found.size() + " services");
            return null;
        }
        IBinder[] got = new IBinder[1];
        CountDownLatch bound = new CountDownLatch(1);
        mConnection = new ServiceConnection() {
            @Override public void onServiceConnected(ComponentName name, IBinder service) {
                got[0] = service;
                bound.countDown();
            }
            @Override public void onServiceDisconnected(ComponentName name) {}
        };
        bindService(intent, mConnection, BIND_AUTO_CREATE);
        bound.await(10, TimeUnit.SECONDS);
        return got[0] == null ? null : IDecodeService.Stub.asInterface(got[0]);
    }

    private ServiceConnection mConnection;

    private interface Call {
        void call(DecodeRequest request) throws Exception;
    }

    /**
     * Whether the service closed its copy of a request's descriptor when the call returned: the request carries the
     * read end of a pipe, this app closes its own copy after the call, and a write then fails with EPIPE only when no
     * read end is left open anywhere.
     */
    private String closedByService(Call call) throws Exception {
        ParcelFileDescriptor[] pipe = ParcelFileDescriptor.createPipe();
        DecodeRequest r = new DecodeRequest();
        r.file = pipe[0];
        r.ownerPackage = "selftest";
        r.priority = IDecodeService.PRIORITY_USER_WAITING;
        r.mimeTypeHint = "image/png";
        String outcome;
        try {
            call.call(r);
            outcome = "answered";
        } catch (SecurityException e) {
            outcome = "refused";
        }
        pipe[0].close();
        try {
            Os.write(pipe[1].getFileDescriptor(), new byte[] {1}, 0, 1);
            return outcome + ", still open in the service";
        } catch (android.system.ErrnoException e) {
            return e.errno == OsConstants.EPIPE ? null : outcome + ", write failed: " + e.getMessage();
        } finally {
            pipe[1].close();
        }
    }

    // The service closes a request's descriptor when it refuses it at once: a bad box, a caller naming another
    // user's image (SecurityException), and a region with bad arguments.
    private void descriptorChecks() throws Exception {
        IDecodeService s = bind();
        if (s == null) {
            fail("binder bind", "no service");
            return;
        }
        String[] what = {"thumbnail with a zero box", "frames with a zero box", "region with bad arguments",
            "probe naming another user", "thumbnail naming another user"};
        Call[] calls = {
            r -> s.decodeThumbnail(r, 0, 10),
            r -> s.decodeFrames(r, 10, 0),
            r -> s.decodeRegion(r, -1, 0, 10, 10, 1),
            r -> {
                r.ownerUser = 9999;
                s.probe(r);
            },
            r -> {
                r.ownerUser = 9999;
                s.decodeThumbnail(r, 10, 10);
            },
        };
        for (int i = 0; i < calls.length; i++) {
            String open = closedByService(calls[i]);
            if (open == null) {
                pass("descriptor closed by the service: " + what[i], "");
            } else {
                fail("descriptor closed by the service: " + what[i], open);
            }
        }
        unbindService(mConnection);
    }

    private DecodeRequest request(File f) throws Exception {
        DecodeRequest r = new DecodeRequest();
        r.file = ParcelFileDescriptor.open(f, ParcelFileDescriptor.MODE_READ_ONLY);
        r.ownerPackage = "selftest";
        r.priority = IDecodeService.PRIORITY_USER_WAITING;
        r.mimeTypeHint = "image/jpeg";
        return r;
    }

    private static final String SERVICE_PACKAGE = "de.diamaneos.sanitizer";

    private void binderChecks(File images) throws Exception {
        IDecodeService s = bind();
        if (s == null) {
            fail("binder bind", "no service");
            return;
        }
        // The service's own VM starts on first use.
        File photo = new File(images, "photo12.jpg");
        File turned = new File(images, "photo12-rot90.jpg");
        ImageInfo info = s.probe(request(photo));
        if (info.status == IDecodeService.STATUS_OK && info.width == 4000 && info.height == 3000) {
            pass("binder probe", info.width + "x" + info.height + " format " + info.format);
        } else {
            fail("binder probe", "status " + info.status + " " + info.width + "x" + info.height);
        }
        // A wallpaper-sized box: fitted exactly, not to an integer factor.
        Thumbnail w = s.decodeThumbnail(request(photo), 1080, 2400);
        checkThumbnail(s, "binder screen-sized thumbnail", w, 1080, 810, 0);
        // EXIF orientation 6 in a 300x200 box as shown: stored 200x150, turned by 90 degrees to 150x200.
        Thumbnail t = s.decodeThumbnail(request(turned), 300, 200);
        checkThumbnail(s, "binder turned thumbnail", t, 200, 150, 90);
        // A small output: one stripe that holds the whole height.
        Thumbnail small = s.decodeThumbnail(request(photo), 64, 64);
        checkThumbnail(s, "binder small thumbnail", small, 64, 48, 0);
        colourCheck(s, new File(images, "p3-chart.jpg"));
        framesCheck(s, new File(images, "anim.gif"));
        gainmapCheck(s, new File(images, "ultrahdr.jpg"));
        Thumbnail bad = s.decodeThumbnail(request(photo), 0, 10);
        if (bad.status == IDecodeService.STATUS_INVALID) {
            pass("binder refuses a zero box", "");
        } else {
            fail("binder refuses a zero box", "status " + bad.status);
        }
        unbindService(mConnection);
    }

    /**
     * The Display P3 chart through the service against Android's own decode in this app (test builds only): the same
     * colour space, and every patch of a 10 x 8 grid within 3 levels. Skipped when the chart was not pushed.
     */
    private void colourCheck(IDecodeService s, File chart) throws Exception {
        if (!chart.exists()) {
            pass("binder colour", "skipped, no " + chart);
            return;
        }
        Thumbnail t = s.decodeThumbnail(request(chart), 4096, 4096);
        String broken = DecodeChecks.check(t, 4096, 4096);
        if (broken != null || t.status != IDecodeService.STATUS_OK || t.rotation != 0) {
            fail("binder colour", "thumbnail " + broken + " status " + t.status);
            return;
        }
        byte[] frame = new byte[t.width * t.height * 4];
        for (int i = 0; i * t.stripeRows < t.height; i++) {
            byte[] stripe = s.readStripe(t.handle, i);
            if (DecodeChecks.check(t, i, stripe) != null) {
                fail("binder colour", "stripe " + i);
                return;
            }
            System.arraycopy(stripe, 0, frame, i * t.stripeRows * t.width * 4, stripe.length);
        }
        s.release(t.handle);
        Bitmap vm = Bitmap.createBitmap(t.width, t.height, Bitmap.Config.ARGB_8888, true, checkedColour(t.colorSpace, t.colorDescription));
        vm.copyPixelsFromBuffer(ByteBuffer.wrap(frame));
        Bitmap ref = ImageDecoder.decodeBitmap(ImageDecoder.createSource(chart),
                (d, info, src) -> d.setAllocator(ImageDecoder.ALLOCATOR_SOFTWARE));
        if (ref.getWidth() != vm.getWidth() || ref.getHeight() != vm.getHeight()
                || !ref.getColorSpace().equals(vm.getColorSpace())) {
            fail("binder colour", "Android " + ref.getWidth() + "x" + ref.getHeight() + " " + ref.getColorSpace()
                    + ", VM " + vm.getWidth() + "x" + vm.getHeight() + " " + vm.getColorSpace());
            return;
        }
        ByteBuffer a = ByteBuffer.allocate(vm.getByteCount()), b = ByteBuffer.allocate(ref.getByteCount());
        vm.copyPixelsToBuffer(a);
        ref.copyPixelsToBuffer(b);
        double worst = 0;
        int w = vm.getWidth(), h = vm.getHeight();
        for (int r = 0; r < 8; r++) {
            for (int c = 0; c < 10; c++) {
                double[] sa = new double[3], sb = new double[3];
                int n = 0;
                for (int y = r * h / 8 + 4; y < (r + 1) * h / 8 - 4; y++) {
                    for (int x = c * w / 10 + 4; x < (c + 1) * w / 10 - 4; x++, n++) {
                        int i = (y * w + x) * 4;
                        for (int k = 0; k < 3; k++) {
                            sa[k] += a.get(i + k) & 0xff;
                            sb[k] += b.get(i + k) & 0xff;
                        }
                    }
                }
                for (int k = 0; k < 3 && n > 0; k++) worst = Math.max(worst, Math.abs(sa[k] - sb[k]) / n);
            }
        }
        if (worst <= 3) {
            pass("binder colour", vm.getColorSpace().getName() + ", largest patch difference "
                    + String.format(java.util.Locale.ROOT, "%.2f", worst) + " levels");
        } else {
            fail("binder colour", "largest patch difference " + worst + " levels");
        }
    }

    /** An animated GIF frame by frame through the service: five checked frames with their times. */
    private void framesCheck(IDecodeService s, File gif) throws Exception {
        if (!gif.exists()) {
            pass("binder frames", "skipped, no " + gif);
            return;
        }
        Frames f = s.decodeFrames(request(gif), 512, 512);
        String broken = DecodeChecks.check(f, 512, 512);
        if (broken != null || f.status != IDecodeService.STATUS_OK || f.frameCount != 5) {
            fail("binder frames", "frames " + broken + " status " + f.status + " count " + f.frameCount);
            return;
        }
        int rows = f.frameCount * f.height;
        long total = 0;
        for (int i = 0; i * f.stripeRows < rows; i++) {
            byte[] stripe = s.readStripe(f.handle, i);
            if (DecodeChecks.check(f, i, stripe) != null) {
                fail("binder frames", "stripe " + i);
                return;
            }
            total += stripe.length;
        }
        s.release(f.handle);
        if (total == (long) rows * f.width * 4) {
            pass("binder frames", f.frameCount + " frames of " + f.width + "x" + f.height + ", loops " + f.loopCount);
        } else {
            fail("binder frames", "total " + total);
        }
    }

    /**
     * An Ultra HDR photo through the service against Android's own decode in this app: a gain map of the same size,
     * the same parameters, every pixel within 2 levels. Skipped when the photo was not pushed.
     */
    private void gainmapCheck(IDecodeService s, File photo) throws Exception {
        if (!photo.exists()) {
            pass("binder gain map", "skipped, no " + photo);
            return;
        }
        Thumbnail t = s.decodeThumbnail(request(photo), 4096, 4096);
        String broken = DecodeChecks.check(t, 4096, 4096);
        if (broken != null || t.status != IDecodeService.STATUS_OK || t.gainmapWidth == 0) {
            fail("binder gain map", "thumbnail " + broken + " status " + t.status + " gain " + t.gainmapWidth);
            return;
        }
        byte[] gain = new byte[t.gainmapWidth * t.gainmapHeight * 4];
        for (int i = 0; i * t.gainmapStripeRows < t.gainmapHeight; i++) {
            byte[] stripe = s.readGainmapStripe(t.handle, i);
            if (DecodeChecks.checkGainmap(t, i, stripe) != null) {
                fail("binder gain map", "stripe " + i);
                return;
            }
            System.arraycopy(stripe, 0, gain, i * t.gainmapStripeRows * t.gainmapWidth * 4, stripe.length);
        }
        s.release(t.handle);
        Gainmap vm = DecodeChecks.gainmapOf(t, gain);
        Bitmap ref = ImageDecoder.decodeBitmap(ImageDecoder.createSource(photo),
                (d, info, src) -> d.setAllocator(ImageDecoder.ALLOCATOR_SOFTWARE));
        Gainmap g = ref.getGainmap();
        Bitmap rc = g == null ? null : g.getGainmapContents();
        Bitmap vc = vm.getGainmapContents();
        if (rc == null || rc.getWidth() != vc.getWidth() || rc.getHeight() != vc.getHeight()) {
            fail("binder gain map", "Android " + (rc == null ? "none" : rc.getWidth() + "x" + rc.getHeight())
                    + ", VM " + vc.getWidth() + "x" + vc.getHeight());
            return;
        }
        float[][] mine = {vm.getRatioMin(), vm.getRatioMax(), vm.getGamma(), vm.getEpsilonSdr(), vm.getEpsilonHdr(),
                {vm.getMinDisplayRatioForHdrTransition(), vm.getDisplayRatioForFullHdr()}};
        float[][] theirs = {g.getRatioMin(), g.getRatioMax(), g.getGamma(), g.getEpsilonSdr(), g.getEpsilonHdr(),
                {g.getMinDisplayRatioForHdrTransition(), g.getDisplayRatioForFullHdr()}};
        for (int i = 0; i < mine.length; i++) {
            for (int k = 0; k < mine[i].length; k++) {
                if (Math.abs(mine[i][k] - theirs[i][k]) > 1e-3f * Math.max(1f, Math.abs(theirs[i][k]))) {
                    fail("binder gain map", "parameter " + i + "." + k + ": Android " + theirs[i][k] + ", VM "
                            + mine[i][k]);
                    return;
                }
            }
        }
        // Android keeps a grey gain map as ALPHA_8, the service sends it as RGBA with equal channels.
        boolean alphaOnly = rc.getConfig() == Bitmap.Config.ALPHA_8;
        int worst = 0;
        for (int y = 0; y < vc.getHeight(); y++) {
            for (int x = 0; x < vc.getWidth(); x++) {
                int a = vc.getPixel(x, y), b = rc.getPixel(x, y);
                int va = android.graphics.Color.red(a);
                int vb = alphaOnly ? android.graphics.Color.alpha(b) : android.graphics.Color.red(b);
                worst = Math.max(worst, Math.abs(va - vb));
            }
        }
        if (worst <= 2) {
            pass("binder gain map", vc.getWidth() + "x" + vc.getHeight() + ", largest difference " + worst
                    + " levels");
        } else {
            fail("binder gain map", "largest difference " + worst + " levels");
        }
    }

    private void checkThumbnail(IDecodeService s, String what, Thumbnail t, int w, int h, int rotation)
            throws Exception {
        if (t.status != IDecodeService.STATUS_OK || t.width != w || t.height != h || t.rotation != rotation
                || t.stripeRows < 1 || t.stripeRows > t.height
                || (long) t.stripeRows * t.width * 4 > IDecodeService.MAX_STRIPE_BYTES) {
            fail(what, "status " + t.status + " " + t.width + "x" + t.height + " rotation " + t.rotation
                    + " stripeRows " + t.stripeRows);
            return;
        }
        long total = 0;
        int stripes = (t.height + t.stripeRows - 1) / t.stripeRows;
        for (int i = 0; i < stripes; i++) {
            byte[] stripe = s.readStripe(t.handle, i);
            int rows = Math.min(t.stripeRows, t.height - i * t.stripeRows);
            if (stripe.length != rows * t.width * 4) {
                fail(what, "stripe " + i + " has " + stripe.length + " bytes");
                return;
            }
            total += stripe.length;
        }
        boolean beyond = s.readStripe(t.handle, stripes).length == 0;
        s.release(t.handle);
        boolean gone = s.readStripe(t.handle, 0).length == 0;
        if (total == (long) t.width * t.height * 4 && beyond && gone) {
            pass(what, t.width + "x" + t.height + " rotation " + t.rotation + ", " + stripes + " stripes of "
                    + t.stripeRows + " rows, released");
        } else {
            fail(what, "total " + total + " beyond " + beyond + " gone " + gone);
        }
    }

    private void lockdownChecks(Decoder d) {
        // 1: open, 2: mmap, 3: spin, 4: lockdown report, 5: fork. With seccomp strict, every hook that makes a
        // forbidden system call is killed by the kernel: no 1x1 report comes back, the request fails as INVALID.
        Decoder.Request report = call(d, GuestLink.OP_HOOK, 4, 0, null, 40000);
        if (report.status == GuestLink.OK && report.answer.pixels[0] == 1 && report.answer.pixels[1] == 0) {
            pass("lockdown seccomp strict entered", "errno 0");
        } else {
            fail("lockdown seccomp strict entered", "status " + report.status
                    + (report.answer != null && report.answer.pixels != null
                            ? " errno " + (report.answer.pixels[1] & 0xff) : ""));
        }
        String[] names = {"", "open", "mmap", "spin", "", "fork"};
        for (int hook : new int[] {1, 2, 5, 3}) {
            long t0 = SystemClock.uptimeMillis();
            Decoder.Request r = call(d, GuestLink.OP_HOOK, hook, 0, null, 45000);
            long ms = SystemClock.uptimeMillis() - t0;
            // Killed: the worker died, which is no verdict on a file, so "unavailable" (never cached).
            if (r.status == Decoder.UNAVAILABLE && r.died) {
                pass("lockdown kills " + names[hook], ms + " ms");
            } else {
                fail("lockdown kills " + names[hook], "status " + r.status + (r.answer != null
                        && r.answer.pixels != null ? " report " + (r.answer.pixels[0] & 0xff) : "") + ", " + ms
                        + " ms");
            }
        }
        // 8: a write at the last byte of the worker's part of the arena, 9: just past it, which must kill it.
        Decoder.Request inside = call(d, GuestLink.OP_HOOK, 8, 0, null, 40000);
        Decoder.Request past = call(d, GuestLink.OP_HOOK, 9, 0, null, 40000);
        if (inside.status == GuestLink.OK && inside.answer.pixels[0] == 1 && past.status == Decoder.UNAVAILABLE
                && past.died) {
            pass("worker reaches only its part of the arena", "");
        } else {
            fail("worker reaches only its part of the arena", "inside " + inside.status + ", past " + past.status
                    + (past.answer != null ? " written" : ""));
        }
    }

    private void leakChecks(Decoder d, File images) throws Exception {
        // Another request's metadata (its EXIF text, read for the thumbnail) must not reach the next worker: a worker
        // scans its own memory for it.
        byte[] seed = read(new File(images, "exif-seed.jpg"));
        String marker = "LK" + Long.toHexString(System.nanoTime() & 0xffffffffffL);
        marker = (marker + "0000000000").substring(0, 12); // the length of "Holiday shot"
        // Above the small lane's limit, so the thumbnail is made in the big lane, where the scan runs too (hooks always
        // go there): the next worker of the same lane looks for it.
        byte[] withMarker = java.util.Arrays.copyOf(replace(seed, "Holiday shot".getBytes(), marker.getBytes()),
                GuestLink.SMALL_INPUT_BYTES + 4096);
        Decoder.Request thumb = call(d, GuestLink.OP_THUMBNAIL, 64, 64, withMarker, 20000);
        Decoder.Request scan = hookCall(d, 6, marker.getBytes());
        // The control: a text of the VM program itself, so in every worker's memory on any build. The reply magic is
        // no control: the phone VM's workers did not hold it before their reply, the build machine's did.
        Decoder.Request control = hookCall(d, 6, "/proc/self/maps".getBytes());
        boolean ok = thumb.status == GuestLink.OK && scan.status == GuestLink.OK && scan.answer.pixels[0] == 0
                && control.status == GuestLink.OK && control.answer.pixels[0] == 1;
        if (ok) {
            pass("no leak between requests", "marker not found in the next worker (" + (scan.answer.pixels[1] & 0xff)
                    + " regions scanned), the control found");
        } else {
            // found: 0 none, 1 the marker reached the next worker, 2 the scan could not run (detail and stage say why:
            // stage 2 no bytes sent, 4 maps not opened, 5 maps not read, detail the errno).
            fail("no leak between requests", "thumbnail " + thumb.status + ", scan " + scan.status + scanned(scan)
                    + ", control " + control.status + scanned(control));
        }
    }

    private static String scanned(Decoder.Request r) {
        return r.answer != null && r.answer.pixels != null && r.answer.pixels.length >= 3
                ? " found " + r.answer.pixels[0] + " detail " + (r.answer.pixels[1] & 0xff) + " stage "
                        + (r.answer.pixels[2] & 0xff)
                : " no reply";
    }

    private Decoder.Request hookCall(Decoder d, int hook, byte[] input) {
        Decoder.Request r = d.run(new Decoder.Request(GuestLink.OP_HOOK, hook, 0, input, input.length, 0, "selftest",
                true, SystemClock.uptimeMillis() + 30000).forUser(Decoder.ANY_USER));
        r.releaseCharge();
        return r;
    }

    private static byte[] replace(byte[] in, byte[] from, byte[] to) {
        byte[] out = in.clone();
        outer:
        for (int i = 0; i + from.length <= in.length; i++) {
            for (int j = 0; j < from.length; j++) if (in[i + j] != from[j]) continue outer;
            System.arraycopy(to, 0, out, i, to.length);
            return out;
        }
        return out;
    }

    private void failClosedChecks(GuestVm vm, Decoder d, byte[] file, File source) throws Exception {
        // 1. The VM stops while a request runs: the request answers UNAVAILABLE, nothing is decoded here.
        d.clearCache();
        Thread stopper = new Thread(() -> {
            SystemClock.sleep(50);
            vm.stop();
        });
        stopper.start();
        Decoder.Request r = call(d, GuestLink.OP_THUMBNAIL, 4096, 4096, file, 20000);
        stopper.join();
        log("info fail-closed mid-request: status " + r.status);
        // 2. The VM cannot start (its kernel is gone): requests answer UNAVAILABLE within their deadline.
        vm.setImagesForTest(new File(source, "missing-kernel"), new File(source, "missing-initrd"));
        vm.stop();
        d.clearCache();
        int unavailable = 0;
        long worst = 0;
        for (int i = 0; i < 3; i++) {
            long t0 = SystemClock.uptimeMillis();
            Decoder.Request x = call(d, GuestLink.OP_THUMBNAIL, 256, 256, file, 5000);
            worst = Math.max(worst, SystemClock.uptimeMillis() - t0);
            if (x.status == Decoder.UNAVAILABLE && x.answer == null) unavailable++;
        }
        vm.setImagesForTest(new File(source, "kernel"), new File(source, "initrd.img"));
        if (unavailable == 3 && worst <= 5500) {
            pass("fail closed without a VM", "3 of 3 unavailable, worst " + worst + " ms, no decode outside the VM");
        } else {
            fail("fail closed without a VM", unavailable + " of 3 unavailable, worst " + worst + " ms");
        }
        // 3. With the kernel back, the service recovers on its own after its backoff.
        long t0 = SystemClock.uptimeMillis();
        Decoder.Request back = null;
        while (SystemClock.uptimeMillis() - t0 < 90000) {
            back = call(d, GuestLink.OP_THUMBNAIL, 256, 256, file, 10000);
            if (back.status == GuestLink.OK) break;
            SystemClock.sleep(1000);
        }
        long ms = SystemClock.uptimeMillis() - t0;
        if (back != null && back.status == GuestLink.OK) {
            pass("recovers after backoff", ms + " ms");
        } else {
            fail("recovers after backoff", "status " + (back == null ? "none" : back.status) + " after " + ms + " ms");
        }
    }

    // The wire colour of a checked reply as a public ColorSpace, as the framework's GateColorSpaces builds it.
    private static android.graphics.ColorSpace checkedColour(int value, float[] description) {
        final android.graphics.ColorSpace.Named[] named = {android.graphics.ColorSpace.Named.SRGB,
                android.graphics.ColorSpace.Named.DISPLAY_P3, android.graphics.ColorSpace.Named.ADOBE_RGB,
                android.graphics.ColorSpace.Named.PRO_PHOTO_RGB, android.graphics.ColorSpace.Named.BT2020,
                android.graphics.ColorSpace.Named.BT2020_HLG, android.graphics.ColorSpace.Named.BT2020_PQ,
                android.graphics.ColorSpace.Named.LINEAR_SRGB};
        if (value >= 0 && value < named.length) return android.graphics.ColorSpace.get(named[value]);
        if (value != 8 || description == null || description.length != 16) {
            throw new IllegalArgumentException("unchecked colour " + value);
        }
        final float[] xyz = java.util.Arrays.copyOf(description, 9);
        final android.graphics.ColorSpace.Rgb.TransferParameters transfer =
                new android.graphics.ColorSpace.Rgb.TransferParameters(description[9], description[10],
                        description[11], description[12], description[13], description[14], description[15]);
        final android.graphics.ColorSpace matched = android.graphics.ColorSpace.match(xyz, transfer);
        return matched != null ? matched : new android.graphics.ColorSpace.Rgb("Unknown", xyz, transfer);
    }
}
