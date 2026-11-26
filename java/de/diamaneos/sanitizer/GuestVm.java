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

import android.content.Context;
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;
import android.system.ErrnoException;
import android.system.Os;
import android.system.virtualmachine.VirtualMachine;
import android.system.virtualmachine.VirtualMachine.LifecycleOutcome;
import android.system.virtualmachine.VirtualMachineCallback;
import android.system.virtualmachine.VirtualMachineConfig;
import android.system.virtualmachine.VirtualMachineManager;
import android.util.Log;

import java.io.File;
import java.io.IOException;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.Executor;
import java.util.concurrent.Executors;

/**
 * The decoder VM: a raw protected VM with the DiamaneOS kernel and a one-program initramfs (vm/decoder_vm.cpp), no
 * Microdroid. It is started early, kept running, and started again with backoff when it stops or stops answering.
 *
 * <p>The kernel and initramfs ship in the virtualization APEX, where release signing signs them again with the key
 * pvmfw trusts (sign_virt_apex). They are passed to the VM manager where they are: for a protected VM it takes kernel
 * files only with a label from a trusted source (VmImages), and the APEX's files are system_file. A copy in app data
 * (app_data_file) is refused, which an earlier version did. The label is checked here before each start, so a wrong
 * path fails with its reason. pvmfw still refuses a kernel not signed with the build's key, and the kernel's
 * signature covers the initramfs.
 *
 * <p>Raw VMs are configured through the VM framework's hidden custom image API, reached by reflection: this app is
 * platform-signed and holds USE_CUSTOM_VIRTUAL_MACHINE.
 */
final class GuestVm implements Decoder.Vm {
    private static final String TAG = "DecoderVm";
    static final String NAME = "decoder";
    // Where an earlier version copied the images, in device-protected storage. Removed at every start.
    private static final String OLD_COPY = "decoder-vm";

    private final Context mContext; // device-protected storage, so the VM runs before the first unlock
    private File mKernel;
    private File mInitrd;
    private final long mMemoryBytes;
    interface Factory { VirtualMachine create() throws Exception; }
    private final Executor mCallbacks;
    private final Factory mFactory;

    private VirtualMachine mVm;
    // A kept connection per lane: [0] the big lane, [1] the small lane.
    private final GuestLink[] mLinks = new GuestLink[2];
    // The starts and how each ended (VmRuns): each start's callbacks carry its number and record its own end, so a
    // late callback of an instance stopped earlier never marks the current one stopped.
    private final VmRuns mRuns = new VmRuns();

    // The test app's VM (images from /data/local/tmp on a debuggable build). The product's takes system_file only.
    private final boolean mTest;
    // Two lanes (the small one beside the big one) and two vCPUs or more for them, unless a debuggable build's test
    // asks for the single lane (DebugBuild.SINGLE_LANE).
    private final boolean mLanes = !DebugBuild.singleLaneForTest();
    static final int LANE_VCPUS = 2;
    private volatile String mCpus = "not started";

    GuestVm(Context context, File kernel, File initrd, long memoryBytes) {
        this(context, kernel, initrd, memoryBytes, false);
    }

    GuestVm(Context context, File kernel, File initrd, long memoryBytes, boolean test) {
        this(context, kernel, initrd, memoryBytes, test, null, Executors.newSingleThreadExecutor());
    }

    GuestVm(Context context, File kernel, File initrd, long memoryBytes, boolean test,
            Factory factory, Executor callbacks) {
        mFactory = factory;
        mCallbacks = callbacks;
        mContext = context.createDeviceProtectedStorageContext();
        mKernel = kernel;
        mInitrd = initrd;
        mMemoryBytes = memoryBytes;
        mTest = test;
    }

    /** Test builds only: other image files for the next start (the self-test's fail-closed check). */
    synchronized void setImagesForTest(File kernel, File initrd) {
        if (!mTest) throw new IllegalStateException("not a test VM");
        mKernel = kernel;
        mInitrd = initrd;
    }

    @Override
    public synchronized boolean isRunning() {
        return mVm != null && mRuns.running();
    }

    /**
     * Starts the VM unless it runs, and returns a working link, pinged within the deadline. Throws when the VM does
     * not come up in time: the caller fails closed and the scheduler starts again with backoff.
     */
    @Override
    public synchronized Decoder.Connection link(boolean small, long deadline) throws IOException {
        int lane = small ? 1 : 0;
        GuestLink kept = mLinks[lane];
        if (kept != null && !kept.isBroken() && mRuns.running()) {
            return new Decoder.Connection(kept, mRuns.current(), true);
        }
        if (kept != null) kept.close();
        mLinks[lane] = null;
        if (mVm == null || !mRuns.running()) start();
        final int generation = mRuns.current();
        IOException last = null;
        while (SystemClock.uptimeMillis() < deadline && mRuns.running(generation)) {
            try {
                GuestLink link = openLink(small, Math.min(deadline, SystemClock.uptimeMillis() + 2000));
                mLinks[lane] = link;
                return new Decoder.Connection(link, generation, false);
            } catch (Exception e) {
                last = e instanceof IOException ? (IOException) e : new IOException(e);
                if (!mRuns.running(generation)) break;
                SystemClock.sleep(100);
            }
        }
        // Not up in time: this start goes, here under this lock, so no other lane's newer start can be stopped for it.
        stop();
        throw last != null ? last : new IOException("VM not ready");
    }

    private GuestLink openLink(boolean small, long deadline) throws IOException {
        ParcelFileDescriptor pfd = null;
        GuestLink link = null;
        try {
            LifecycleFaults.at("vm-connect");
            pfd = mVm.connectVsock(small ? GuestLink.SMALL_PORT : GuestLink.PORT);
            LifecycleFaults.at("link-wrap");
            link = new GuestLink(FdChannel.nonBlocking(pfd), small);
            LifecycleFaults.at("link-ping");
            link.ping(deadline);
            return link;
        } catch (Throwable failure) {
            if (link != null) try { link.close(); } catch (Throwable ignored) {}
            if (pfd != null && (link == null || !link.closed())) {
                try { pfd.close(); } catch (Throwable ignored) {}
            }
            if (failure instanceof IOException) throw (IOException) failure;
            if (failure instanceof Error) throw (Error) failure;
            throw new IOException(failure);
        }
    }

    /** Probe only the expected live generation. Failure never starts or stops any VM. */
    @Override
    public synchronized boolean probe(boolean small, int generation, long deadline) {
        if (mVm == null || !mRuns.running(generation)) return false;
        int lane = small ? 1 : 0;
        GuestLink link = mLinks[lane];
        try {
            if (link == null || link.isBroken()) {
                link = openLink(small, deadline);
                mLinks[lane] = link;
            } else link.ping(deadline);
            return mRuns.running(generation);
        } catch (Throwable failure) {
            if (link != null) link.close();
            if (mLinks[lane] == link) mLinks[lane] = null;
            return false;
        }
    }

    @Override
    public synchronized Decoder.Connection link(boolean small, long deadline, Decoder.Attempt attempt)
            throws IOException {
        try { return link(small, deadline); }
        finally {
            attempt.generation = mRuns.current();
            attempt.started = mRuns.startSucceeded(attempt.generation);
        }
    }

    @Override public long retryWait(int generation, long now) { return mRuns.retryWait(generation, now); }
    @Override public boolean confirmed(int generation) { return mRuns.confirmed(generation); }
    @Override public void awaitEnd(int generation, long millis) throws InterruptedException {
        mRuns.awaitEnd(generation, millis);
    }
    @Override public void switching(int generation) { mRuns.switching(generation); }

    /** Stops that start, only while it is the current one (a start only begins in link, under this lock). */
    @Override
    public synchronized void stop(int generation) {
        if (generation == mRuns.current()) stop();
    }

    /** Stops the VM. The next link() starts it again. */
    @Override
    public synchronized void stop() {
        if (mVm == null) return;
        final int generation = mRuns.current();
        if (!mRuns.claimRecovery(generation, SystemClock.uptimeMillis())) {
            throw new IllegalStateException("VM teardown retry pending");
        }
        try { stopClaimed(generation); }
        finally { mRuns.recoveryReturned(generation); }
    }

    private void stopClaimed(int generation) {
        for (int i = 0; i < mLinks.length; i++) {
            if (mLinks[i] != null) mLinks[i].close();
            mLinks[i] = null;
        }
        mRuns.observe(generation, outcome(mVm));
        mRuns.stopping();
        if (!mRuns.confirmed(generation)) {
            try { LifecycleFaults.at("vm-stop"); mRuns.observe(generation, mVm.retireAndGetLifecycleOutcome()); }
            catch (Throwable failure) {
                mRuns.error(generation, "VM teardown not confirmed");
            }
        }
        mRuns.observe(generation, outcome(mVm));
        if (!mRuns.confirmed(generation)) throw new IllegalStateException("VM teardown not confirmed");
        VirtualMachine retired = mVm;
        mVm = null;
        // Close releases Java resources after the positive end. It supplies no additional stop evidence.
        try { LifecycleFaults.at("vm-close"); retired.close(); } catch (Throwable ignored) {}
        finally { mRuns.retired(generation); }
    }

    private void start() throws IOException {
        stop();
        final int generation = mRuns.begin();
        try {
            LifecycleFaults.at("vm-create");
            VirtualMachine vm = mFactory != null ? mFactory.create() : create();
            mVm = vm;
            LifecycleFaults.at("callback-install");
            vm.setCallback(task -> {
                LifecycleFaults.at("callback-submit");
                mCallbacks.execute(task);
            }, callbacks(generation));
            LifecycleFaults.at("vm-run");
            vm.run();
            mRuns.started(generation);
            try { Log.i(TAG, "VM started, " + (mMemoryBytes >> 20) + " MiB"); } catch (Throwable ignored) {}
        } catch (Throwable failure) {
            mRuns.startFailed(generation, outcome(mVm));
            if (mRuns.confirmed(generation)) {
                VirtualMachine retired = mVm;
                mVm = null;
                if (retired != null) try { LifecycleFaults.at("vm-close"); retired.close(); } catch (Throwable ignored) {}
                mRuns.retired(generation);
            }
            try {
                LifecycleFaults.at("start-log");
                String error = printable(causes(failure));
                mRuns.detail(generation, error);
                Log.e(TAG, "VM start failed: " + error, failure);
            } catch (Throwable ignored) {}
            if (failure instanceof Error) throw (Error) failure;
            throw new IOException("VM start failed", failure);
        }
    }

    private static LifecycleOutcome outcome(VirtualMachine vm) {
        if (vm == null) return LifecycleOutcome.DEFINITELY_NEVER_LAUNCHED;
        try {
            LifecycleFaults.at("vm-observe");
            LifecycleOutcome value = vm.getLifecycleOutcome();
            return value == null ? LifecycleOutcome.UNKNOWN : value;
        } catch (Throwable unavailable) { return LifecycleOutcome.UNKNOWN; }
    }

    @Override public String diagnostics(long now) { return mRuns.diagnostics(now); }

    private VirtualMachine create() throws Exception {
        deleteTree(new File(mContext.getFilesDir(), OLD_COPY));
        File kernel = mKernel;
        File initrd = mInitrd;
        checkLabel(kernel, mTest);
        checkLabel(initrd, mTest);
        VirtualMachineConfig config = rawConfig(kernel, initrd);
        VirtualMachineManager vmm = mContext.getSystemService(VirtualMachineManager.class);
        // A fresh instance each start: the VM keeps no state, so it never needs its old instance data. A stored
        // VM that no longer loads (a config of an older build) is deleted and made again (StoredVm).
        return StoredVm.fresh(new StoredVm.Slot<VirtualMachine>() {
            @Override public VirtualMachine get() throws Exception { return vmm.get(NAME); }
            @Override public void close(VirtualMachine v) throws Exception { v.close(); }
            @Override public void delete() throws Exception { vmm.delete(NAME); }
            @Override public VirtualMachine create() throws Exception { return vmm.create(NAME, config); }
        }, (message, cause) -> Log.w(TAG, message + ": " + printable(causes(cause))));
    }

    private VirtualMachineCallback callbacks(final int generation) {
        return new VirtualMachineCallback() {
            @Override public void onPayloadStarted(VirtualMachine v) {}
            @Override public void onPayloadReady(VirtualMachine v) {}
            @Override public void onPayloadFinished(VirtualMachine v, int exitCode) {}
            @Override public void onError(VirtualMachine v, int errorCode, String message) {
                mRuns.error(generation, "VM error");
                try {
                    String error = printable("VM error " + errorCode + ": " + message);
                    mRuns.detail(generation, error);
                    Log.e(TAG, "VM start " + generation + ": " + error);
                } catch (Throwable ignored) {}
            }
            @Override public void onStopped(VirtualMachine v, int reason) {
                // Only the privileged per-instance receipt can confirm, regardless of callback numbering.
                LifecycleOutcome observation = outcome(v);
                mRuns.observe(generation, observation);
                if (observation == LifecycleOutcome.UNKNOWN) mRuns.error(generation, "VM termination unknown");
                try { LifecycleFaults.at("callback-log"); Log.w(TAG, "VM start " + generation + " stopped, reason " + reason); }
                catch (Throwable ignored) {}
            }
        };
    }

    // The hidden raw VM API by reflection. DiamaneOS's Virtualization makes the same calls directly in a twin
    // compiled with the virt APEX (guest/decoder_vm/apitwin), so an upstream change breaks the build: keep the two in
    // step.
    private VirtualMachineConfig rawConfig(File kernel, File initrd) throws ReflectiveOperationException {
        String p = "android.system.virtualmachine.VirtualMachineCustomImageConfig";
        Class<?> imageConfig = Class.forName(p);
        Class<?> builderClass = Class.forName(p + "$Builder");
        Class<?> diskClass = Class.forName(p + "$Disk");
        Class<?> partitionClass = Class.forName(p + "$Partition");
        Object b = builderClass.getConstructor().newInstance();
        builderClass.getMethod("setName", String.class).invoke(b, NAME);
        String[] startupFault = DebugBuild.startupFaultParams();
        for (String parameter : startupFault) {
            builderClass.getMethod("addParam", String.class).invoke(b, parameter);
        }
        builderClass.getMethod("setKernelPath", String.class).invoke(b, kernel.getPath());
        builderClass.getMethod("setInitrdPath", String.class).invoke(b, initrd.getPath());
        // A protected raw VM needs an instance partition. The framework creates and initialises instance.img in the
        // VM's directory when the VM is created, before run() opens this path.
        File instance = new File(new File(new File(mContext.getDataDir(), "vm"), NAME), "instance.img");
        Object disk = diskClass.getMethod("RWDisk", String.class).invoke(null, (Object) null);
        Object partition = partitionClass.getConstructor(String.class, String.class, boolean.class, String.class)
                .newInstance("vm-instance", instance.getPath(), true, null);
        diskClass.getMethod("addPartition", partitionClass).invoke(disk, partition);
        builderClass.getMethod("addDisk", diskClass).invoke(b, disk);
        // Two lanes need exactly two vCPUs, a count DiamaneOS's Virtualization lets a raw VM ask for and the VM manager
        // checks against the host's CPUs.
        if (mLanes) {
            builderClass.getMethod("setCpuCount", int.class).invoke(b, LANE_VCPUS);
        }
        mCpus = mLanes ? String.valueOf(LANE_VCPUS) : "1";
        Object image = builderClass.getMethod("build").invoke(b);

        VirtualMachineConfig.Builder vb = new VirtualMachineConfig.Builder(mContext);
        Method set = VirtualMachineConfig.Builder.class.getMethod("setCustomImageConfig", imageConfig);
        set.invoke(vb, image);
        // The custom image's vCPU count, when set, takes the place of this topology.
        return vb.setProtectedVm(true)
                .setDebugLevel(VirtualMachineConfig.DEBUG_LEVEL_NONE)
                .setMemoryBytes(mMemoryBytes)
                .setCpuTopology(VirtualMachineConfig.CPU_TOPOLOGY_ONE_CPU)
                .build();
    }

    /** Why the last start failed, as the VM manager said it, or "". Cleared at every start. */
    @Override
    public String lastError() {
        return mRuns.lastError();
    }

    /** Debuggable builds only: a test holds the VM down (DebugBuild.DOWN_UNTIL). */
    @Override
    public boolean heldDown() {
        if (!DebugBuild.vmHeldDown()) return false;
        mRuns.error("held down for a test (" + DebugBuild.DOWN_UNTIL + ")");
        return true;
    }

    /** Drops only the link captured by this request, never another start or a later connection on the lane. */
    @Override
    public synchronized void dropLink(boolean small, Decoder.Connection connection) {
        int lane = small ? 1 : 0;
        if (mRuns.current() != connection.generation || mLinks[lane] != connection.link) return;
        mLinks[lane].close();
        mLinks[lane] = null;
    }

    @Override
    public String cpus() {
        return mCpus;
    }

    /** Counts the VM's starts. */
    @Override
    public int generation() {
        return mRuns.current();
    }

    @Override
    public boolean endedOnItsOwn(int generation, long waitMillis) {
        return mRuns.endedOnItsOwn(generation, waitMillis);
    }

    /** Whether this VM has the small lane (two lanes, two vCPUs or more). */
    @Override
    public boolean lanes() {
        return mLanes;
    }

    /** Text as it may be printed: control characters become spaces, at most 2000 characters. */
    static String printable(String s) {
        StringBuilder b = new StringBuilder(Math.min(s.length(), 2000));
        for (int i = 0; i < s.length() && b.length() < 2000; i++) {
            char c = s.charAt(i);
            b.append(c < 0x20 || c == 0x7f || (c >= 0x80 && c < 0xa0) || c == 0x2028 || c == 0x2029 ? ' ' : c);
        }
        return b.toString();
    }

    private static String causes(Throwable e) {
        StringBuilder b = new StringBuilder();
        for (Throwable t = e; t != null && b.length() < 2000; t = t.getCause()) {
            if (b.length() > 0) b.append(" <- ");
            b.append(t.getClass().getSimpleName()).append(": ").append(t.getMessage());
            if (t.getCause() == t) break;
        }
        return b.toString();
    }

    // The VM manager's own rule for a protected VM's kernel files, checked first so a refusal names its cause.
    private static void checkLabel(File f, boolean test) throws IOException {
        String label;
        try {
            byte[] v = Os.getxattr(f.getPath(), "security.selinux");
            int n = v.length;
            while (n > 0 && v[n - 1] == 0) n--;
            label = new String(v, 0, n, StandardCharsets.US_ASCII);
        } catch (ErrnoException e) {
            throw new IOException("VM image " + f + " not readable: " + e.getMessage());
        }
        if (!VmImages.labelAllowed(label, test)) {
            throw new IOException("VM image " + f + " has label " + label + ", which the VM manager refuses");
        }
    }

    private static void deleteTree(File f) {
        File[] kids = f.listFiles();
        if (kids != null) for (File k : kids) deleteTree(k);
        f.delete();
    }
}
