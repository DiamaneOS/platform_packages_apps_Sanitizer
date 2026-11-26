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

package android.system.virtualmachine;

/** Stateful host AVF contract with separate launch and exit evidence, independent of DEAD and callbacks. */
public class VirtualMachine {
    public enum LifecycleOutcome { DEFINITELY_NEVER_LAUNCHED, CHILD_EXIT_OBSERVED, UNKNOWN, FUTURE_NONTERMINAL }
    public interface Connector { android.os.ParcelFileDescriptor open(int port) throws Exception; }
    public volatile Connector connector = port -> { throw new UnsupportedOperationException(); };
    public interface Action { void run() throws Exception; }
    public volatile Action beforeCreate = () -> {};
    public volatile Action afterCreate = () -> {};
    public volatile Action afterCid = () -> {};
    public volatile Action afterRegister = () -> {};
    public volatile Action beforeChild = () -> {};
    public volatile Action afterChild = () -> {};
    public volatile Action afterStart = () -> {};
    public volatile Action stopAction = () -> {};
    public volatile int stops, closes;
    public volatile boolean reportEnd = true;
    public volatile boolean observeStop = true;
    public volatile boolean queryFails;
    private final Object mLock = new Object();
    private Remote mVirtualMachine, mReceipt;
    private int mCid = -1;
    private boolean mStartRequested, mRegistered;
    private LifecycleOutcome mOutcome = LifecycleOutcome.DEFINITELY_NEVER_LAUNCHED;
    private java.util.concurrent.Executor executor;
    private VirtualMachineCallback callback;
    public static final class Remote implements android.system.virtualizationservice.IVirtualMachine {
        public volatile int state;
        public volatile boolean queryFails, childCreated, exitObserved, failedBeforeChild;
        public int getState() throws Exception {
            if (queryFails) throw new java.io.IOException("management contact lost");
            return state;
        }
    }
    public void seedRunning() {
        mVirtualMachine = new Remote(); mReceipt = mVirtualMachine;
        mVirtualMachine.state = 1; mVirtualMachine.childCreated = true;
        mCid = 42; mRegistered = true; mStartRequested = true; mOutcome = LifecycleOutcome.UNKNOWN;
    }
    public int getCid() { synchronized (mLock) { return mCid; } }
    public int getStatus() {
        synchronized (mLock) {
            try { return !queryFails && mVirtualMachine != null && mVirtualMachine.getState() >= 1
                    && mVirtualMachine.getState() <= 4 ? 1 : 0; }
            catch (Exception ignored) { return 0; }
        }
    }
    public LifecycleOutcome getLifecycleOutcome() {
        synchronized (mLock) {
            if (mOutcome != LifecycleOutcome.UNKNOWN) return mOutcome;
            if (!mStartRequested) return LifecycleOutcome.DEFINITELY_NEVER_LAUNCHED;
            if (queryFails || mReceipt == null || mReceipt.queryFails) return LifecycleOutcome.UNKNOWN;
            if (mReceipt.failedBeforeChild) mOutcome = LifecycleOutcome.DEFINITELY_NEVER_LAUNCHED;
            else if (mReceipt.exitObserved) mOutcome = LifecycleOutcome.CHILD_EXIT_OBSERVED;
            return mOutcome;
        }
    }
    public LifecycleOutcome retireAndGetLifecycleOutcome() {
        synchronized (mLock) {
            if (queryFails || mReceipt == null || mReceipt.queryFails) return LifecycleOutcome.UNKNOWN;
            if (!mReceipt.childCreated) {
                mReceipt.failedBeforeChild = true; mReceipt.state = 6;
            } else if (getStatus() == 1) {
                try { stop(); } catch (Exception unavailable) { return LifecycleOutcome.UNKNOWN; }
            }
            return getLifecycleOutcome();
        }
    }
    public void run() throws Exception {
        synchronized (mLock) {
            if (getLifecycleOutcome() == LifecycleOutcome.UNKNOWN) throw new IllegalStateException("previous launch unknown");
            mStartRequested = false; mRegistered = false;
            mOutcome = LifecycleOutcome.DEFINITELY_NEVER_LAUNCHED;
            beforeCreate.run();
            mVirtualMachine = new Remote(); mReceipt = mVirtualMachine;
            afterCreate.run();
            mCid = 42;
            afterCid.run();
            mRegistered = true;
            afterRegister.run();
            mStartRequested = true; mOutcome = LifecycleOutcome.UNKNOWN;
            try { beforeChild.run(); }
            catch (Exception | Error failure) {
                mReceipt.failedBeforeChild = true; mReceipt.state = 6; throw failure;
            }
            mReceipt.childCreated = true;
            mReceipt.state = 1;
            afterChild.run();
            afterStart.run();
        }
    }
    public void observeExit() {
        synchronized (mLock) {
            if (mReceipt != null && mReceipt.childCreated) mReceipt.exitObserved = true;
        }
    }
    public void stop() throws Exception {
        synchronized (mLock) {
            stops++;
            if (getStatus() != 1) throw new IllegalStateException("VM is not running");
            stopAction.run();
            mVirtualMachine.state = 6;
            if (observeStop) observeExit();
            try { if (reportEnd) deliver(1); }
            finally { mVirtualMachine = null; mCid = -1; }
        }
    }
    public void deliver(int reason) {
        if (reason > 0 && reason != 18) observeExit();
        deliverUnknown(reason);
    }
    public void deliverUnknown(int reason) {
        java.util.concurrent.Executor e = executor;
        VirtualMachineCallback c = callback;
        if (mRegistered && e != null && c != null) e.execute(() -> {
            synchronized (mLock) { mVirtualMachine = null; mCid = -1; }
            c.onStopped(this, reason);
        });
    }
    public void close() { closes++; try { stop(); } catch (Exception ignored) {} }
    public void setCallback(java.util.concurrent.Executor e, VirtualMachineCallback c) { executor = e; callback = c; }
    public android.os.ParcelFileDescriptor connectVsock(int port) throws Exception {
        return connector.open(port);
    }
}
