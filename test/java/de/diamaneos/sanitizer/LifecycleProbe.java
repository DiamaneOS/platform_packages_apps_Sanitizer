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
import android.app.Instrumentation;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.ServiceConnection;
import android.os.Build;
import android.os.Bundle;
import android.os.IBinder;
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;
import de.diamaneos.sanitizer.decode.DecodeRequest;
import de.diamaneos.sanitizer.decode.IDecodeService;
import de.diamaneos.sanitizer.decode.Thumbnail;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.zip.CRC32;
import java.util.zip.DeflaterOutputStream;

/** Test APK only, drives the real service through Binder without occupying its provider dump thread. */
public final class LifecycleProbe extends Instrumentation {
    private int mRequired = 1;
    @Override public void onCreate(Bundle arguments) {
        super.onCreate(arguments);
        if (arguments != null) mRequired = Math.max(1, Math.min(64, Integer.parseInt(arguments.getString("successes", "1"))));
        start();
    }

    @Override public void onStart() {
        Bundle result = new Bundle();
        Context context = getTargetContext();
        CountDownLatch connected = new CountDownLatch(1);
        IDecodeService[] remote = new IDecodeService[1];
        ServiceConnection connection = new ServiceConnection() {
            @Override public void onServiceConnected(ComponentName name, IBinder binder) {
                remote[0] = IDecodeService.Stub.asInterface(binder);
                connected.countDown();
            }
            @Override public void onServiceDisconnected(ComponentName name) { remote[0] = null; }
        };
        boolean bound = false;
        File fixture = null;
        int status = Activity.RESULT_CANCELED;
        try {
            if ("user".equals(Build.TYPE)) throw new IllegalStateException("debug device proof only");
            File directory = context.getCacheDir();
            if (directory == null) throw new IllegalStateException("test cache unavailable");
            fixture = File.createTempFile("r4-lifecycle-", ".png", directory);
            bound = context.bindService(new Intent().setComponent(new ComponentName(
                    "de.diamaneos.sanitizer", "de.diamaneos.sanitizer.DecodeService")),
                    connection, Context.BIND_AUTO_CREATE);
            if (!bound || !connected.await(15, TimeUnit.SECONDS)) throw new IllegalStateException("service bind failed");
            long until = SystemClock.uptimeMillis() + 120000;
            int requests = 0, successes = 0;
            while (SystemClock.uptimeMillis() < until) {
                // A distinct valid PNG each time prevents a cache hit from satisfying recovery.
                long seed = SystemClock.elapsedRealtimeNanos() + requests;
                try (FileOutputStream output = new FileOutputStream(fixture)) {
                    output.write(png(seed));
                }
                IDecodeService service = remote[0];
                if (service == null) throw new IllegalStateException("service disconnected");
                Thumbnail answer;
                try (ParcelFileDescriptor input = ParcelFileDescriptor.open(fixture,
                        ParcelFileDescriptor.MODE_READ_ONLY)) {
                    DecodeRequest request = new DecodeRequest();
                    request.file = input;
                    request.ownerPackage = context.getPackageName();
                    request.ownerUser = 0;
                    request.priority = IDecodeService.PRIORITY_USER_WAITING;
                    request.mimeTypeHint = "image/png";
                    answer = service.decodeThumbnail(request, 5, 3);
                }
                requests++;
                if (answer != null && answer.status == IDecodeService.STATUS_OK) {
                    try {
                        byte[] pixels = service.readStripe(answer.handle, 0);
                        checkPixels(answer, pixels, seed);
                    } finally { service.release(answer.handle); }
                    if (++successes >= mRequired) {
                        result.putString("r4", "PASS requests=" + requests + " successes=" + successes + " synthetic-pixels=60");
                        status = Activity.RESULT_OK;
                        break;
                    }
                    continue;
                }
                if (answer == null || answer.status != IDecodeService.STATUS_UNAVAILABLE) {
                    throw new IllegalStateException("unexpected failure status " + (answer == null ? -1 : answer.status));
                }
                SystemClock.sleep(100);
            }
            if (status != Activity.RESULT_OK) throw new IllegalStateException("synthetic decode recovery timed out");
        } catch (Throwable failure) {
            result.putString("r4", "FAIL " + failure);
        } finally {
            try { if (bound) context.unbindService(connection); }
            finally {
                if (fixture != null) fixture.delete();
                finish(status, result);
            }
        }
    }

    private static void checkPixels(Thumbnail answer, byte[] pixels, long seed) {
        if (answer.width != 5 || answer.height != 3 || pixels == null || pixels.length != 60) {
            throw new IllegalStateException("unexpected synthetic pixel result");
        }
        for (int i = 0; i < pixels.length; i++) {
            int channel = i % 4;
            int expected = channel == 3 ? 255 : (int) (seed >>> (channel * 8)) & 255;
            if ((pixels[i] & 255) != expected) throw new IllegalStateException("fresh PNG pixel mismatch");
        }
    }

    // A small PNG fixture built from bytes, with no host image decoder or user media involved.
    private static byte[] png(long seed) throws Exception {
        ByteArrayOutputStream file = new ByteArrayOutputStream();
        DataOutputStream output = new DataOutputStream(file);
        output.writeLong(0x89504e470d0a1a0aL);
        ByteArrayOutputStream header = new ByteArrayOutputStream();
        DataOutputStream fields = new DataOutputStream(header);
        fields.writeInt(5); fields.writeInt(3);
        fields.write(new byte[] {8, 6, 0, 0, 0});
        chunk(output, "IHDR", header.toByteArray());
        chunk(output, "diAM", java.nio.ByteBuffer.allocate(8).putLong(seed).array());
        ByteArrayOutputStream compressed = new ByteArrayOutputStream();
        try (DeflaterOutputStream pixels = new DeflaterOutputStream(compressed)) {
            for (int y = 0; y < 3; y++) {
                pixels.write(0);
                for (int x = 0; x < 5; x++) {
                    pixels.write((int) seed & 255);
                    pixels.write((int) (seed >> 8) & 255);
                    pixels.write((int) (seed >> 16) & 255);
                    pixels.write(255);
                }
            }
        }
        chunk(output, "IDAT", compressed.toByteArray());
        chunk(output, "IEND", new byte[0]);
        return file.toByteArray();
    }
    private static void chunk(DataOutputStream output, String type, byte[] bytes) throws Exception {
        byte[] name = type.getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        CRC32 crc = new CRC32(); crc.update(name); crc.update(bytes);
        output.writeInt(bytes.length); output.write(name); output.write(bytes); output.writeInt((int) crc.getValue());
    }
}
