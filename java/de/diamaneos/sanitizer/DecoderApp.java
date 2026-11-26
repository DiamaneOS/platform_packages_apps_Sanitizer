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

import android.app.Application;
import android.os.Process;

import java.io.File;

/**
 * The decode service's process. It is persistent and direct boot aware, so it starts early in boot, before the first
 * unlock, and starts the VM right away: early in uptime the VM's memory is least scattered, and the first request
 * does not wait for a VM start.
 */
public final class DecoderApp extends Application implements DecoderProvider {
    /** The decoder VM's kernel and initramfs, in the virtualization APEX, signed by sign_virt_apex. */
    static final File VM_KERNEL = new File("/apex/com.android.virt/etc/fs/decoder_vm_kernel");
    static final File VM_INITRD = new File("/apex/com.android.virt/etc/decoder_vm_initrd.img");

    /**
     * The VM's memory, 288 MiB (the user's decision, 2026-11-18). A worker may use what the VM has free when it starts,
     * less a margin (vm/decoder_vm.cpp, worker_memory), so no size can make a worker run out: a file that needs more is
     * refused. Measured in the arm64 test VM (qemu, the same kernel and program): at 288 MiB the kernel shows 266 MiB
     * (the arena's mapping) and 241 MiB free after the broker's start, so a worker gets about 233 MiB, enough for a
     * 12 MP single-image HEIC (222 MiB) and a 50 MP progressive JPEG at the box's scale (144 MiB). A protected VM
     * keeps a little more for itself than qemu: a phone run gives the real figures.
     */
    static final long VM_MEMORY_BYTES = 288L << 20;

    private static final String PERMISSION = "de.diamaneos.sanitizer.permission.DECODE";

    private Decoder mDecoder;

    @Override
    public void onCreate() {
        super.onCreate();
        // Only the service's own process holds the VM. The isolated process that reads app resources
        // (AppImagesService) runs this too and may not start a VM (isolated_app has no hypervisor access).
        if (!Process.isIsolated() && getPackageName().equals(Application.getProcessName())) {
            decoder().warmUp();
        }
    }

    @Override
    public synchronized Decoder decoder() {
        if (mDecoder == null) {
            Decoder.sTimingLog = DebugBuild.timingLog();
            // The per-request user lines (DecoderUsers) for the release suite: debuggable builds only.
            Decoder.sUserLog = DebugBuild.debuggable();
            Decoder.sLimits = DebugBuild.decoderLimits();
            mDecoder = new Decoder(new GuestVm(this, VM_KERNEL, VM_INITRD, VM_MEMORY_BYTES));
        }
        return mDecoder;
    }

    @Override
    public String callerPermission() {
        return PERMISSION;
    }

    @Override
    public String[] allowedCallers() {
        // The client tests only on a debuggable build, through the same gate as every other test hook.
        return Callers.allowed(DebugBuild.debuggable());
    }
}
