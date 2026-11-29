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

import android.app.Service;
import android.content.Intent;
import android.os.Binder;
import android.os.IBinder;
import android.os.Process;
import android.os.SystemClock;
import android.os.UserHandle;
import android.os.UserManager;
import android.util.Log;

import de.diamaneos.sanitizer.decode.AppImageFiles;
import de.diamaneos.sanitizer.decode.AppImagesRequest;
import de.diamaneos.sanitizer.decode.DecodeChecks;
import de.diamaneos.sanitizer.decode.DecodeRequest;
import de.diamaneos.sanitizer.decode.Frames;
import de.diamaneos.sanitizer.decode.IDecodeService;
import de.diamaneos.sanitizer.decode.ImageInfo;
import de.diamaneos.sanitizer.decode.Thumbnail;

import java.io.IOException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * IDecodeService for MediaProvider, SystemUI and the system server, bound with the action
 * de.diamaneos.sanitizer.action.DECODE. One instance serves every user and profile (singleUser). Callers need the
 * DECODE permission (signature or privileged, allowlisted) and must be on the application's own list. The service
 * reads the caller's file as opaque bytes and hands it to the VM: it never parses it. Every failure answers
 * STATUS_UNAVAILABLE, STATUS_NO_ROOM or a VM status, so callers fail closed. There is no setting or flag that turns
 * any of this off.
 *
 * <p>Every request is of one Android user, its owner user ({@link #ownerUser}), and is shared or per-user content
 * ({@link #shared}). After per-user content enters a run, no image of another user enters it, shared images
 * included. A run that took another user's image is replaced before it takes per-user content. Answers and decoded
 * thumbnails are kept per user (Decoder, ResultCache, the handles here).
 */
public final class DecodeService extends Service {
    private static final String TAG = "DecoderService";

    // Reading the caller's file, which may be a pipe that never ends.
    private static final long READ_MILLIS = 10000;
    // How long a caller waits, queue included. The VM's own work has its own budget (Decoder).
    private static final long USER_WAITING_MILLIS = 20000;
    private static final long BACKGROUND_MILLIS = 60000;
    private DecoderProvider mProvider;
    private Decoder mDecoder;
    // Decoded thumbnails, regions and frames behind handles: per caller and owner user at most Handles.PER_CALLER,
    // each for HANDLE_TIMEOUT_MILLIS. Their pixels stay charged until the last handle or cache entry holding them goes.
    private Handles mHandles;
    // Expires handles when they are due, not only on the next call: a caller that died leaves nothing held.
    private final android.os.Handler mExpiry = new android.os.Handler(android.os.Looper.getMainLooper());
    private final Runnable mExpireTask = () -> mHandles.expire();

    @Override
    public void onCreate() {
        mProvider = (DecoderProvider) getApplication();
        mDecoder = mProvider.decoder();
        mHandles = new Handles(mDecoder, SystemClock::uptimeMillis, IDecodeService.HANDLE_TIMEOUT_MILLIS);
        mAppImages = new AppImagesClient(this);
    }

    // The clean icon cache's warm-up list, resolved in an isolated process (AppImagesService).
    private AppImagesClient mAppImages;

    @Override
    public IBinder onBind(Intent intent) {
        return mBinder;
    }

    // True for the frameworks client tests on a debuggable build (Callers.CLIENT_TESTS), never on a user build.
    private boolean clientTests(int uid) {
        if (!DebugBuild.debuggable()) return false;
        final String[] packages = getPackageManager().getPackagesForUid(uid);
        if (packages == null) return false;
        for (String p : packages) {
            if (Callers.CLIENT_TESTS.equals(p)) return true;
        }
        return false;
    }

    // The system uid is allowed only as the system server's own process: other processes of that uid (Settings and
    // the rest) use the system server's decode gate, which decides whose image each request is.
    private void checkCaller() {
        enforceCallingPermission(mProvider.callerPermission(), "decode service");
        int uid = Binder.getCallingUid();
        if (UserHandle.getAppId(uid) == Process.SYSTEM_UID) {
            if (systemServer(uid, Binder.getCallingPid())) return;
            Log.w(TAG, "refused: uid " + uid + " is not the system server's process");
            throw new SecurityException("not the system server: use its decode gate");
        }
        String[] packages = getPackageManager().getPackagesForUid(uid);
        if (packages != null) {
            for (String p : packages) {
                for (String allowed : mProvider.allowedCallers()) {
                    if (allowed.equals(p)) return;
                }
            }
        }
        throw new SecurityException("not an allowed caller of the decode service");
    }

    // Callers that ask for the apps of every user: they must name the owner user of each request.
    private static final String SYSTEMUI = "com.android.systemui";
    // A launcher hosts the widgets of its user's profiles (a work profile's): it may name a profile of its user.
    private static final String LAUNCHER = "com.android.launcher3";

    /**
     * The owner user of a request: the Android user whose image it is (Owners). Anything the caller may not say is
     * refused: a request whose owner user is not known never reaches the VM. Call on the binder thread.
     */
    // Only the verified system server can assert an installed-APK or an item-bound export. These domains are
    // per-user content to Decoder, so neither private images nor other recipients can enter their VM run.
    private boolean exportDomain(DecodeRequest request, int uid) {
        return request != null && ExportDomains.special(systemServer(uid, Binder.getCallingPid()), request.forUid);
    }

    private int ownerUser(DecodeRequest request) {
        final int uid = Binder.getCallingUid();
        final int asked = request != null ? request.ownerUser : IDecodeService.NO_USER;
        // DiamaneOS: only the verified media-sharing clone of the authenticated provider's user.
        if (MediaCloneUsers.allows(this, uid, asked)) return asked;
        final int forUid = request != null ? request.forUid : -1;
        if (exportDomain(request, uid)) {
            return mDecoder.exportOwner(asked, forUid, request.ownerPackage);
        }
        try {
            return Owners.decide(caller(uid), uid, UserHandle.getUserHandleForUid(uid).getIdentifier(), asked,
                    forUid, mUsers);
        } catch (Owners.Refused e) {
            Log.w(TAG, "request refused: uid " + uid + " " + e.getMessage());
            throw new SecurityException("decode request refused: the caller " + e.getMessage());
        }
    }

    /** Whether a request is shared (Owners), decided from the calling process. Call on the binder thread. */
    private boolean shared(DecodeRequest request) {
        final int uid = Binder.getCallingUid();
        final int forUid = request != null ? request.forUid : -1;
        if (exportDomain(request, uid)) {
            return false;
        }
        return Owners.shared(caller(uid), forUid, forUid >= 0 && isSystemUi(forUid));
    }

    // Who calls: the system server's process, SystemUI of user 0, a launcher, or any other app.
    private Owners.Caller caller(int uid) {
        if (UserHandle.getAppId(uid) == Process.SYSTEM_UID && systemServer(uid, Binder.getCallingPid())) {
            return Owners.Caller.SYSTEM_SERVER;
        }
        if (isSystemUi(uid)) return Owners.Caller.SYSTEMUI;
        if (runs(uid, LAUNCHER)) return Owners.Caller.LAUNCHER;
        if (testCaller(uid)) return Owners.Caller.TEST;
        return Owners.Caller.APP;
    }

    private final Owners.Users mUsers = new Owners.Users() {
        @Override
        public int profileParent(int user) {
            return DecodeService.this.profileParent(user);
        }

        @Override
        public boolean actsForAllUsers(int uid) {
            return checkPermission("android.permission.INTERACT_ACROSS_USERS_FULL", -1, uid)
                    == android.content.pm.PackageManager.PERMISSION_GRANTED;
        }

        @Override
        public boolean actsInProfileGroup(int uid) {
            return checkPermission("android.permission.INTERACT_ACROSS_USERS", -1, uid)
                    == android.content.pm.PackageManager.PERMISSION_GRANTED;
        }

        @Override
        public int userOf(int uid) {
            return UserHandle.getUserHandleForUid(uid).getIdentifier();
        }

        @Override
        public boolean nameable(int user, int uid) {
            final long token = Binder.clearCallingIdentity();
            try {
                final UserHandle named = UserHandle.of(user);
                final UserManager users = getSystemService(UserManager.class);
                if (!users.isUserUnlocked(named) || users.isQuietModeEnabled(named)) return false;
                final boolean hidden = createContextAsUser(named, 0).getSystemService(UserManager.class)
                        .isPrivateProfile();
                return !hidden || checkPermission("android.permission.ACCESS_HIDDEN_PROFILES_FULL", -1, uid)
                        == android.content.pm.PackageManager.PERMISSION_GRANTED;
            } catch (RuntimeException e) {
                return false;
            } finally {
                Binder.restoreCallingIdentity(token);
            }
        }
    };

    // A test caller (Callers: debuggable builds only): the frameworks decode client's tests or the self-test.
    private boolean testCaller(int uid) {
        if (!DebugBuild.debuggable()) return false;
        final String[] packages = getPackageManager().getPackagesForUid(uid);
        if (packages == null || packages.length != 1) return false;
        return Callers.CLIENT_TESTS.equals(packages[0]) || Callers.SELF_TEST.equals(packages[0]);
    }

    // The system server's pid, from its decode gate's provider (which runs only in the system server): the system
    // uid alone cannot tell the system server from other processes of that uid. Looked up once, at the first call
    // of the system uid, and kept: the system server's process lives as long as this one.
    private static final String GATE_AUTHORITY = "de.diamaneos.vmdecode";
    private volatile int mSystemServerPid = -1;

    private boolean systemServer(int uid, int pid) {
        if (uid != Process.SYSTEM_UID) return false;
        int known = mSystemServerPid;
        if (known <= 0) known = lookUpSystemServer();
        return known > 0 && pid == known;
    }

    private synchronized int lookUpSystemServer() {
        if (mSystemServerPid > 0) return mSystemServerPid;
        final long identity = Binder.clearCallingIdentity();
        try {
            final android.content.pm.ProviderInfo gate = getPackageManager().resolveContentProvider(GATE_AUTHORITY,
                    0);
            if (gate == null || gate.applicationInfo == null || gate.applicationInfo.uid != Process.SYSTEM_UID
                    || !"android".equals(gate.packageName)) {
                Log.w(TAG, "the system server's decode gate is not there: no process of the system uid is let in");
                return -1;
            }
            final android.os.Bundle reply = getContentResolver().call(
                    android.net.Uri.parse("content://" + GATE_AUTHORITY), "broker", null, null);
            final int pid = reply == null ? -1 : reply.getInt("pid", -1);
            if (pid > 0) mSystemServerPid = pid;
            return pid;
        } catch (RuntimeException e) {
            Log.w(TAG, "the system server's process is not known yet: " + e);
            return -1;
        } finally {
            Binder.restoreCallingIdentity(identity);
        }
    }

    // SystemUI's own uid (user 0): it shows the notifications, clipboard and tiles of every user.
    private boolean isSystemUi(int uid) {
        return UserHandle.getUserHandleForUid(uid).getIdentifier() == 0 && runs(uid, SYSTEMUI);
    }

    private boolean runs(int uid, String pkg) {
        final String[] packages = getPackageManager().getPackagesForUid(uid);
        if (packages == null) return false;
        for (String p : packages) {
            if (pkg.equals(p)) return true;
        }
        return false;
    }

    // The user a profile belongs to, -1 for a user that is no profile.
    private int profileParent(int user) {
        final UserHandle parent = getSystemService(UserManager.class).getProfileParent(UserHandle.of(user));
        return parent != null && parent.getIdentifier() != user ? parent.getIdentifier() : -1;
    }

    // Reads of caller files run here, so a read that never returns (a stalled FUSE file) costs a reader thread, not a
    // binder thread. Reader slots per lane, per binder caller and in all, stuck reads and the hand-over of what a read
    // made: Reads.
    private static final ExecutorService READERS = Executors.newCachedThreadPool(r -> {
        Thread t = new Thread(r, "decoder-read");
        t.setDaemon(true);
        return t;
    });
    private static final Reads READS = new Reads(READERS);

    private Decoder.Request run(DecodeRequest request, int owner, int op, int a, int b) {
        return run(request, owner, op, a, b, 0, 0, 0);
    }

    // owner: the request's owner user (ownerUser). c, d, e: a region's width, height and sample size (OP_REGION).
    private Decoder.Request run(DecodeRequest request, int owner, int op, int a, int b, int c, int d, int e) {
        boolean waiting = request != null && request.priority == IDecodeService.PRIORITY_USER_WAITING;
        long deadline = SystemClock.uptimeMillis() + (waiting ? USER_WAITING_MILLIS : BACKGROUND_MILLIS);
        // The fair queue's lane: the package that supplied the bytes, per owner user, so one user's work never takes
        // the places of the same app in another user.
        String lane = QuotaLanes.of(owner, request != null ? request.ownerPackage : null,
                caller(Binder.getCallingUid()) == Owners.Caller.SYSTEM_SERVER, Binder.getCallingUid(),
                request != null ? request.forUid : -1);
        Decoder.Request failed = new Decoder.Request(op, a, b, null, 0, 0, lane, waiting, deadline).forUser(owner);
        if (request == null || request.file == null
                || request.gainmapOnly != (op == GuestLink.OP_GAINMAP || op == GuestLink.OP_GAIN_REGION)
                || request.gainmapPreview && op != GuestLink.OP_THUMBNAIL) {
            failed.status = GuestLink.INVALID;
            return failed;
        }
        boolean shared = shared(request); // per-user content of one user at a time in the VM (Decoder)
        // Fairness before memory: a busy lane is refused before anything is allocated. Its descriptor is closed by
        // the binder method (closeQuietly), like on every way out before the read takes it.
        if (!mDecoder.admit(lane)) return failed;
        boolean handedOver = false;
        try {
            FdChannel.Input in = read(request, op, lane);
            if (in == null) return failed; // no reader slot, or the read did not end in time: unavailable
            if (in.status != FdChannel.Input.OK) {
                // Only a file too large or not at its start is a verdict. No memory now is "try again shortly", a
                // slow or failed read or a turn to wait for is "try again later".
                failed.status = in.status == FdChannel.Input.TOO_LARGE || in.status == FdChannel.Input.OFFSET
                        ? GuestLink.INVALID
                        : in.status == FdChannel.Input.NO_MEMORY ? Decoder.NO_ROOM : Decoder.UNAVAILABLE;
                return failed;
            }
            Decoder.Request r = null;
            try {
                r = new Decoder.Request(op, a, b, in.data, in.len, in.reserved, lane, waiting, deadline);
            } finally {
                if (r == null) dropInput(in, lane);
            }
            // The request owns the bytes now, and drops them when the VM's reply begins (Decoder.run).
            r.user = owner; // answers are cached per owner user
            r.shared = shared;
            r.source = in.source;
            r.digest = in.digest;
            r.c = c;
            r.d = d;
            r.e = e;
            handedOver = true; // from here the decoder gives the admission back (runAdmitted)
            return mDecoder.runAdmitted(r);
        } finally {
            if (!handedOver) mDecoder.leave(lane);
        }
    }

    /**
     * Reads the caller's file on a reader thread (Reads), waiting at most READ_MILLIS for the read. Null when the
     * lane or the binder caller had no reader slot (refused at once, no wait) or the read did not end in time: then the
     * reader gives back what it made once it ends. Call on the binder thread: the caller's uid counts its reads.
     * The descriptor is taken from the request here: from now on only the reader closes it.
     */
    private FdChannel.Input read(DecodeRequest request, int op, String lane) {
        // A probe reads the head. A larger admitted descriptor is transported without a Java input buffer.
        boolean head = op == GuestLink.OP_PROBE;
        int max = head ? IDecodeService.MAX_PROBE_BYTES : IDecodeService.MAX_BUFFERED_BYTES;
        boolean stream = !head;
        long deadline = SystemClock.uptimeMillis() + READ_MILLIS;
        FdChannel channel = new FdChannel(request.file);
        Reads.Read<FdChannel.Input> read = () -> {
            // A large regular file (not on FUSE) streams to the VM, anything else is read into memory here.
            FdChannel.Input in = stream ? channel.streamInput(IDecodeService.MAX_BUFFERED_BYTES,
                    IDecodeService.MAX_INPUT_BYTES, deadline, mDecoder, lane) : null;
            if (in == null) {
                in = channel.readInput(max, head, deadline, mDecoder, lane);
            }
            // A raw camera file's size is its preview's, which can lie beyond the head: probed whole (up to the
            // buffered cap), as Android's codec reads it, when the file can be read again from its start.
            if (head && in.status == FdChannel.Input.OK && in.len == IDecodeService.MAX_PROBE_BYTES
                    && GuestLink.rawCamera(in.data, in.len) && channel.readsAgain()) {
                mDecoder.release(lane, in.reserved);
                in = channel.readInput(IDecodeService.MAX_BUFFERED_BYTES, true, deadline, mDecoder, lane);
            }
            return in;
        };
        Reads.Drop<FdChannel.Input> drop = in -> dropInput(in, lane);
        Runnable close = () -> {
            try {
                channel.close();
            } catch (IOException ignored) {
                // closed already
            }
        };
        int caller = Binder.getCallingUid();
        // Everything is set up: from here Reads owns the descriptor and closes it exactly once, its reader or itself
        // when no reader starts. Until here the binder method's way out (closeQuietly) closes it.
        request.file = null;
        return READS.run(caller, lane, read, drop, close, READ_MILLIS + 1000);
    }

    // An input nobody takes: its budget goes back and a streamed file's descriptor is closed.
    private void dropInput(FdChannel.Input in, String lane) {
        if (in.status == FdChannel.Input.OK) mDecoder.release(lane, in.reserved);
        if (in.source != null) {
            try {
                in.source.close();
            } catch (IOException ignored) {
                // closed already
            }
        }
    }

    // The request's descriptor, when no reader took it: every binder method ends with this, so every way out (a bad
    // box, a refused caller, a busy lane, an exception) closes it at once.
    private static void closeQuietly(DecodeRequest request) {
        if (request == null || request.file == null) return;
        try {
            request.file.close();
        } catch (IOException ignored) {
            // closed already
        } finally {
            request.file = null;
        }
    }

    static int status(int vmStatus) {
        switch (vmStatus) {
            case GuestLink.OK: return IDecodeService.STATUS_OK;
            case GuestLink.UNSUPPORTED: return IDecodeService.STATUS_UNSUPPORTED;
            case GuestLink.INVALID: return IDecodeService.STATUS_INVALID;
            case Decoder.NO_ROOM: return IDecodeService.STATUS_NO_ROOM;
            default: return IDecodeService.STATUS_UNAVAILABLE;
        }
    }

    // Every binder method: a refused caller gets its SecurityException, anything else that goes wrong answers
    // "unavailable" instead of reaching the caller as an exception.
    private final IDecodeService.Stub mBinder = new IDecodeService.Stub() {
        // Each decode method closes the request's descriptor on its way out unless a reader took it (read), so a bad
        // box, a refused caller (SecurityException) or a busy lane never leaves it to the runtime.
        @Override
        public ImageInfo probe(DecodeRequest request) {
            try {
                checkCaller();
                final int owner = ownerUser(request);
                ImageInfo info = new ImageInfo();
                try {
                    Decoder.Request r = DecodeService.this.run(request, owner, GuestLink.OP_PROBE, 0, 0);
                    r.releaseCharge();
                    info.status = status(r.status);
                    if (r.answer != null) info.sourceError = r.answer.sourceError;
                    if (info.status == IDecodeService.STATUS_OK) {
                        info.format = r.answer.format;
                        info.width = r.answer.width;
                        info.height = r.answer.height;
                        info.animated = r.answer.extra == 1;
                        info.colorSpace = r.answer.colorSpace;
                        info.colorDescription = r.answer.colorDescription;
                        info.bitDepth = r.answer.bitDepth;
                        info.hasAlpha = r.answer.hasAlpha;
                        info.plainJpegHeader = r.answer.plainJpegHeader;
                        info.heifTransform = r.answer.heifTransform;
                    }
                    // The callers' own checks, once more before anything leaves.
                    if (DecodeChecks.check(info) != null) {
                        info = new ImageInfo();
                        info.status = IDecodeService.STATUS_INVALID;
                    }
                } catch (Throwable t) {
                    Log.e(TAG, "probe", t);
                    info = new ImageInfo();
                    info.status = IDecodeService.STATUS_UNAVAILABLE;
                }
                return info;
            } finally {
                closeQuietly(request);
            }
        }

        @Override
        public Thumbnail decodeThumbnail(DecodeRequest request, int maxWidth, int maxHeight) {
            try {
                checkCaller();
                final int owner = ownerUser(request);
                try {
                    return thumbnail(request, maxWidth, maxHeight, Binder.getCallingUid(), owner);
                } catch (Throwable t) {
                    Log.e(TAG, "decodeThumbnail", t);
                    Thumbnail th = new Thumbnail();
                    th.status = IDecodeService.STATUS_UNAVAILABLE;
                    return th;
                }
            } finally {
                closeQuietly(request);
            }
        }

        @Override
        public Thumbnail decodeRegion(DecodeRequest request, int left, int top, int width, int height,
                int sampleSize) {
            try {
                checkCaller();
                final int owner = ownerUser(request);
                try {
                    return region(request, left, top, width, height, sampleSize, Binder.getCallingUid(), owner);
                } catch (Throwable t) {
                    Log.e(TAG, "decodeRegion", t);
                    Thumbnail th = new Thumbnail();
                    th.status = IDecodeService.STATUS_UNAVAILABLE;
                    return th;
                }
            } finally {
                closeQuietly(request);
            }
        }

        @Override
        public Frames decodeFrames(DecodeRequest request, int maxWidth, int maxHeight) {
            try {
                checkCaller();
                final int owner = ownerUser(request);
                try {
                    return frames(request, maxWidth, maxHeight, Binder.getCallingUid(), owner);
                } catch (Throwable t) {
                    Log.e(TAG, "decodeFrames", t);
                    Frames f = new Frames();
                    f.status = IDecodeService.STATUS_UNAVAILABLE;
                    return f;
                }
            } finally {
                closeQuietly(request);
            }
        }

        @Override
        public byte[] readStripe(long handle, int index) {
            checkCaller();
            try {
                byte[] out = mHandles.stripe(handle, Binder.getCallingUid(), index, false);
                return out != null ? out : new byte[0];
            } catch (Throwable t) {
                Log.e(TAG, "readStripe", t);
                return new byte[0];
            }
        }

        @Override
        public byte[] readGainmapStripe(long handle, int index) {
            checkCaller();
            try {
                byte[] out = mHandles.stripe(handle, Binder.getCallingUid(), index, true);
                return out != null ? out : new byte[0];
            } catch (Throwable t) {
                Log.e(TAG, "readGainmapStripe", t);
                return new byte[0];
            }
        }

        @Override
        public void release(long handle) {
            checkCaller();
            mHandles.release(handle, Binder.getCallingUid());
        }

        @Override
        public AppImageFiles listAppImageFiles(AppImagesRequest request) {
            // The clean icon cache's warm-up: the system server only (and the client tests on debuggable builds).
            checkCaller();
            final int uid = Binder.getCallingUid();
            if (UserHandle.getAppId(uid) != Process.SYSTEM_UID && !clientTests(uid)) {
                throw new SecurityException("app images are for the system server only");
            }
            final long identity = Binder.clearCallingIdentity();
            try {
                return mAppImages.list(request);
            } finally {
                Binder.restoreCallingIdentity(identity);
            }
        }

        @Override
        public void prepare(DecodeRequest request) {
            // A hint, one way: the user is the caller's (ownerUser), and shared images need no VM of their own.
            try {
                checkCaller();
                final int owner = ownerUser(request);
                if (!shared(request)) mDecoder.prepare(owner);
            } catch (RuntimeException e) {
                Log.w(TAG, "prepare: " + e.getMessage());
            } finally {
                closeQuietly(request); // a hint carries no file
            }
        }
    };

    private Thumbnail thumbnail(DecodeRequest request, int maxWidth, int maxHeight, int uid, int owner) {
        Thumbnail t = new Thumbnail();
        if (maxWidth < 1 || maxHeight < 1 || maxWidth > GuestLink.MAX_DIMENSION
                || maxHeight > GuestLink.MAX_DIMENSION || request == null
                || DecodeChecks.bytesPerPixel(request.pixelFormat) == 0 || !GuestLink.thumbnailFormatOk(request.pixelFormat)
                || request.gainmapOnly && request.pixelFormat != 0
                || request.gainmapPreview && (request.gainmapOnly || request.pixelFormat != 0
                        || maxWidth > 64 || maxHeight > 64)) {
            t.status = IDecodeService.STATUS_INVALID;
            return t;
        }
        final int operation = request.gainmapOnly ? GuestLink.OP_GAINMAP : GuestLink.OP_THUMBNAIL;
        return held(run(request, owner, operation, maxWidth, maxHeight, request.pixelFormat,
                request.gainmapPreview ? 1 : 0, 0),
                maxWidth, maxHeight, uid, owner);
    }

    // A region of the stored image at full detail (GuestLink.OP_REGION), held and read in stripes like a thumbnail.
    private Thumbnail region(DecodeRequest request, int left, int top, int width, int height, int sample, int uid,
            int owner) {
        if (request != null && request.jpegRows) return rows(request, left, top, width, height, sample, uid, owner);
        if (!GuestLink.regionArgsOk(left, top, width, height, sample) || request == null
                || (request.pixelFormat != 7 && DecodeChecks.bytesPerPixel(request.pixelFormat) == 0)
                || request.gainmapOnly && request.pixelFormat != 0
                || request.gainmapPreview) {
            Thumbnail t = new Thumbnail();
            t.status = IDecodeService.STATUS_INVALID;
            return t;
        }
        // Gain pixels only: a region of the gain image (GuestLink.OP_GAIN_REGION).
        final int operation = request.gainmapOnly ? GuestLink.OP_GAIN_REGION : GuestLink.OP_REGION;
        return held(run(request, owner, operation, left, top, width, height, sample | (request.pixelFormat << 16)),
                GuestLink.regionOut(width, sample), GuestLink.regionOut(height, sample), uid, owner);
    }

    // DecodeRequest.jpegRows: a large plain JPEG decoded once, its stripes behind a handle as the request's lane thread
    // reads them from the VM (JpegRows). The request's admission slot stays taken until the stream ends.
    private Thumbnail rows(DecodeRequest request, int left, int top, int width, int height, int sample, int uid,
            int owner) {
        Thumbnail t = new Thumbnail();
        t.status = IDecodeService.STATUS_INVALID;
        if (left != 0 || top != 0 || sample != 1 || !GuestLink.rowsSizeOk(width, height)
                || (long) width * height <= GuestLink.MAX_PIXELS || request.pixelFormat != 0
                || !GuestLink.rowsPriorityOk(request.priority) || request.gainmapOnly
                || request.gainmapPreview) {
            return t;
        }
        Decoder.Request r = run(request, owner, GuestLink.OP_JPEG_ROWS, width, height);
        JpegRows rows = r.rows;
        try {
            t.status = rows != null ? IDecodeService.STATUS_OK
                    : status(r.status == GuestLink.OK ? Decoder.UNAVAILABLE : r.status);
            if (rows == null) return t;
            t.width = width;
            t.height = height;
            t.stripeRows = rows.stripeRows;
            t.colorSpace = r.answer.colorSpace;
            t.colorDescription = r.answer.colorDescription;
            t.gainmapParams = new float[0];
            Handles.Held kept = new Handles.Held(uid, owner, null, width, height, rows.stripeRows);
            kept.rows = rows;
            t.handle = mHandles.add(kept, r);
            if (t.handle == 0) t.status = IDecodeService.STATUS_NO_ROOM;
            else {
                long leftMillis = Math.min(IDecodeService.HANDLE_TIMEOUT_MILLIS,
                        Math.max(1, rows.deadline() - SystemClock.uptimeMillis()));
                mExpiry.postDelayed(mExpireTask, leftMillis + 100);
            }
            return t;
        } finally {
            r.releaseCharge();
            if (rows != null && t.handle == 0) rows.close();
        }
    }

    // The answer of a thumbnail or region request behind a handle, checked against its box. The request keeps its
    // reference to its pixels' budget until the handle is in the table (Handles.add takes it then), and gives back
    // whatever no handle took on every way out, a fault included.
    private Thumbnail held(Decoder.Request r, int maxWidth, int maxHeight, int uid, int owner) {
        try {
            Thumbnail t = new Thumbnail();
            t.status = status(r.status);
            if (t.status != IDecodeService.STATUS_OK) return t;
            GuestLink.Answer a = r.answer;
            t.width = a.width;
            t.height = a.height;
            t.rotation = a.extra;
            t.mirrored = a.mirrored;
            t.colorSpace = a.colorSpace;
            t.colorDescription = a.colorDescription;
            t.pixelFormat = a.pixelFormat;
            final boolean gainOnly = r.op == GuestLink.OP_GAINMAP || r.op == GuestLink.OP_GAIN_REGION;
            t.gainmapOnly = gainOnly;
            t.gainmapMono = gainOnly && a.gainMono;
            t.sourceError = a.sourceError;
            final int bytes = DecodeChecks.bytesPerPixel(a.pixelFormat);
            if (bytes == 0 || a.width > IDecodeService.MAX_STRIPE_BYTES / bytes) {
                t.status = IDecodeService.STATUS_INVALID;
                return t;
            }
            t.stripeRows = Math.min(a.height, IDecodeService.MAX_STRIPE_BYTES / (a.width * bytes));
            Handles.Held kept = new Handles.Held(uid, owner, a.pixels, a.width, a.height, t.stripeRows, bytes);
            t.gainmapParams = new float[0];
            if (a.gainPixels != null) {
                kept.gain = a.gainPixels;
                kept.gainWidth = t.gainmapWidth = a.gainWidth;
                kept.gainHeight = t.gainmapHeight = a.gainHeight;
                kept.gainStripeRows = t.gainmapStripeRows = Math.min(a.gainHeight,
                        Math.max(1, IDecodeService.MAX_STRIPE_BYTES / (a.gainWidth * 4)));
                t.gainmapParams = a.gainParams.clone();
            }
            Thumbnail refused = new Thumbnail();
            t.handle = mHandles.add(kept, r);
            if (t.handle == 0) {
                refused.status = IDecodeService.STATUS_NO_ROOM;
                return refused;
            }
            mExpiry.postDelayed(mExpireTask, IDecodeService.HANDLE_TIMEOUT_MILLIS + 100);
            if (DecodeChecks.check(t, maxWidth, maxHeight, gainOnly) != null) {
                mHandles.release(t.handle, uid);
                refused.status = IDecodeService.STATUS_INVALID;
                return refused;
            }
            return t;
        } finally {
            r.releaseCharge();
        }
    }

    // An animation's frames, held as one tall image (frame after frame) behind a handle, read in stripes like a
    // thumbnail. The request's charge goes as in held.
    private Frames frames(DecodeRequest request, int maxWidth, int maxHeight, int uid, int owner) {
        Frames f = new Frames();
        if (maxWidth < 1 || maxHeight < 1 || maxWidth > GuestLink.MAX_DIMENSION
                || maxHeight > GuestLink.MAX_DIMENSION) {
            f.status = IDecodeService.STATUS_INVALID;
            return f;
        }
        if (request == null || request.frameWindow < 0 || request.frameWindow > IDecodeService.MAX_FRAMES
                || request.firstFrame < 0 || request.firstFrame >= IDecodeService.MAX_TIMELINE_FRAMES
                || request.frameBand < 0 || request.frameBand > GuestLink.MAX_DIMENSION
                || (request.frameBand != 0 && request.frameWindow != 1)
                || (request.frameWindow == 0 && request.firstFrame != 0)) {
            f.status = IDecodeService.STATUS_INVALID;
            return f;
        }
        Decoder.Request r = run(request, owner, GuestLink.OP_FRAMES, maxWidth, maxHeight, request.firstFrame,
                request.frameWindow, request.frameBand);
        try {
            f.status = status(r.status);
            if (f.status != IDecodeService.STATUS_OK) return f;
            GuestLink.Answer a = r.answer;
            f.width = a.width;
            f.height = a.height;
            f.frameCount = a.extra;
            f.loopCount = a.loops;
            f.durations = a.durations.clone();
            f.colorSpace = a.colorSpace;
            f.colorDescription = a.colorDescription;
            f.firstFrame = a.firstFrame;
            f.totalFrames = a.totalFrames;
            f.frameHeight = a.frameHeight;
            f.stripeRows = Math.min(a.height * a.extra, Math.max(1, IDecodeService.MAX_STRIPE_BYTES / (a.width * 4)));
            Handles.Held kept = new Handles.Held(uid, owner, a.pixels, a.width, a.height * a.extra, f.stripeRows);
            Frames refused = new Frames();
            f.handle = mHandles.add(kept, r);
            if (f.handle == 0) {
                refused.status = IDecodeService.STATUS_NO_ROOM;
                return refused;
            }
            mExpiry.postDelayed(mExpireTask, IDecodeService.HANDLE_TIMEOUT_MILLIS + 100);
            if (DecodeChecks.check(f, maxWidth, maxHeight, request.firstFrame, request.frameWindow,
                    request.frameBand) != null) {
                mHandles.release(f.handle, uid);
                refused.status = IDecodeService.STATUS_INVALID;
                return refused;
            }
            return f;
        } finally {
            r.releaseCharge();
        }
    }

    @Override
    public void onTrimMemory(int level) {
        if (level >= TRIM_MEMORY_RUNNING_LOW) mDecoder.clearCache();
    }
}
