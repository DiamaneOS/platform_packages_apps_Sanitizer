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

import android.system.virtualizationservice.IVirtualMachine;
import android.system.virtualizationservice.VirtualMachineLifecycleOutcome;

/** Uses the shipped framework receipt with an independently controlled Binder transport. */
public final class LifecycleBridge extends VirtualMachine {
    private final VmLifecycle receipt = new VmLifecycle();
    public final Raw remote = new Raw();
    private final boolean loseBeforeHandler;
    public LifecycleBridge(boolean loseBeforeHandler) { this.loseBeforeHandler = loseBeforeHandler; }
    @Override public void run() throws Exception {
        receipt.begin(); receipt.attached(remote); receipt.startRequested();
        if (loseBeforeHandler) throw new java.io.IOException("issued transaction not delivered");
        remote.start();
    }
    @Override public LifecycleOutcome getLifecycleOutcome() { return receipt.outcome(); }
    public LifecycleOutcome retireAndGetLifecycleOutcome() {
        try {
            return (LifecycleOutcome) VmLifecycle.class.getDeclaredMethod("retire").invoke(receipt);
        } catch (ReflectiveOperationException unavailableInOldFramework) { return LifecycleOutcome.UNKNOWN; }
    }
    @Override public int getCid() { return 42; }
    @Override public int getStatus() { return remote.child && !remote.exited ? 1 : 0; }
    @Override public void stop() throws Exception {
        if (getStatus() != 1) throw new IllegalStateException("Java status is STOPPED");
        remote.stop(); receipt.preserve();
    }
    @Override public void close() { try { stop(); } catch (Exception ignored) {} }

    public static final class Raw implements IVirtualMachine {
        public boolean queryContact = true, retireContact = true, canObserveExit = true;
        public boolean cancelled, child, exited;
        public int handlers;
        public synchronized void start() throws Exception {
            handlers++;
            if (cancelled) throw new IllegalStateException("native instance consumed");
            child = true;
        }
        @Override public synchronized int getState() { return child && !exited ? 1 : 0; }
        @Override public synchronized int getLifecycleOutcome() throws Exception {
            if (!queryContact) throw new java.io.IOException("query transport lost");
            if (cancelled) return VirtualMachineLifecycleOutcome.DEFINITELY_NEVER_LAUNCHED;
            if (exited) return VirtualMachineLifecycleOutcome.CHILD_EXIT_OBSERVED;
            return VirtualMachineLifecycleOutcome.UNKNOWN;
        }
        @Override public synchronized int retireAndGetLifecycleOutcome() throws Exception {
            if (!retireContact) throw new java.io.IOException("cancel request not delivered");
            if (!child) cancelled = true;
            else if (canObserveExit) exited = true;
            return getLifecycleOutcome();
        }
        @Override public synchronized void stop() { if (child && canObserveExit) exited = true; }
    }
}
