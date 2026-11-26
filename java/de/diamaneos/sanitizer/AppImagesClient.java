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

import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.ServiceConnection;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.os.IBinder;
import android.util.Log;

import de.diamaneos.sanitizer.decode.AppImageFiles;
import de.diamaneos.sanitizer.decode.AppImagesRequest;
import de.diamaneos.sanitizer.decode.IDecodeService;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

/**
 * The decode service's side of the warm-up list: it names the app's APKs (base, splits, shared libraries) to the
 * isolated resolver ({@link AppImagesService}), which opens and parses them, and checks the answer before it goes
 * out: only files of those APKs, with plain entry names and drawable or mipmap resource names, are passed on (a
 * resolver that a hostile resource table took over can name nothing else). This process reads none of the app's
 * resources. A resolver that fails or does not answer in time costs that app its list (STATUS_INVALID), is dropped and
 * started again on the next call. A resolver idle for a minute is let go, so its process does not stay.
 */
final class AppImagesClient {
    private static final String TAG = "DecodeService";
    private static final long BIND_MS = 5_000;
    private static final long RESOLVE_MS = 8_000;
    private static final long IDLE_MS = 60_000;
    private static final java.util.regex.Pattern RESOURCE_NAME =
            java.util.regex.Pattern.compile("[A-Za-z0-9_.]+:(drawable|mipmap)/[A-Za-z0-9_.$-]+");

    private final Context mContext;
    private final Object mLock = new Object();
    private IAppImagesResolver mResolver; // guarded by mLock
    private ServiceConnection mConnection; // guarded by mLock
    private CountDownLatch mBound; // the binding of mConnection, guarded by mLock
    private final android.os.Handler mIdle = new android.os.Handler(android.os.Looper.getMainLooper());
    private final java.util.concurrent.atomic.AtomicInteger mActive = new java.util.concurrent.atomic.AtomicInteger();
    private final Runnable mIdleDrop = () -> {
        if (mActive.get() == 0) drop();
    };
    private final ExecutorService mCalls = Executors.newSingleThreadExecutor(r -> {
        final Thread t = new Thread(r, "app-images");
        t.setDaemon(true);
        return t;
    });

    AppImagesClient(Context context) {
        mContext = context;
    }

    AppImageFiles list(AppImagesRequest request) {
        final AppImageFiles unavailable = new AppImageFiles();
        unavailable.status = IDecodeService.STATUS_UNAVAILABLE;
        final AppImageFiles invalid = new AppImageFiles();
        invalid.status = IDecodeService.STATUS_INVALID;
        if (request == null || request.packageName == null) return invalid;
        final ApplicationInfo ai;
        try {
            ai = mContext.getPackageManager().getApplicationInfo(request.packageName,
                    PackageManager.MATCH_ANY_USER | PackageManager.MATCH_DIRECT_BOOT_AWARE
                            | PackageManager.MATCH_DIRECT_BOOT_UNAWARE);
        } catch (PackageManager.NameNotFoundException e) {
            return invalid;
        }
        final List<String> paths = new ArrayList<>();
        if (ai.sourceDir != null) paths.add(ai.sourceDir);
        if (ai.splitSourceDirs != null) for (String p : ai.splitSourceDirs) paths.add(p);
        if (ai.sharedLibraryFiles != null) {
            for (String p : ai.sharedLibraryFiles) if (p != null && p.endsWith(".apk")) paths.add(p);
        }
        if (paths.isEmpty()) return invalid;
        mActive.incrementAndGet();
        mIdle.removeCallbacks(mIdleDrop);
        try {
            final IAppImagesResolver resolver = resolver();
            if (resolver == null) return unavailable;
            final Future<AppImageFiles> call = mCalls.submit(() -> resolver.resolve(request,
                    paths.toArray(new String[0]), mContext.getResources().getConfiguration(),
                    mContext.getResources().getDisplayMetrics().densityDpi));
            final AppImageFiles reply = call.get(RESOLVE_MS, TimeUnit.MILLISECONDS);
            return reply != null ? checked(reply, paths) : invalid;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return unavailable;
        } catch (Exception e) {
            // This app's resource table broke the resolver, or took too long: this app's list only.
            Log.w(TAG, "app images: the resolver failed, it starts again: " + e);
            drop();
            return invalid;
        } finally {
            if (mActive.decrementAndGet() == 0) mIdle.postDelayed(mIdleDrop, IDLE_MS);
        }
    }

    // The resolver's answer with only the entries this process can vouch for: a file of one of the APKs it named, a
    // plain entry name, a density in range, a drawable's or mipmap's resource name (or none).
    private static AppImageFiles checked(AppImageFiles reply, List<String> paths) {
        if (reply.status != IDecodeService.STATUS_OK) return reply;
        final int n = reply.files == null ? 0 : reply.files.length;
        if (reply.apkPaths == null || reply.apkPaths.length != n || reply.densities == null
                || reply.densities.length != n || (reply.resources != null && reply.resources.length != n)
                || n > IDecodeService.MAX_APP_IMAGE_FILES) {
            final AppImageFiles invalid = new AppImageFiles();
            invalid.status = IDecodeService.STATUS_INVALID;
            return invalid;
        }
        final List<Integer> kept = new ArrayList<>();
        for (int i = 0; i < n; i++) {
            final String file = reply.files[i];
            final String resource = reply.resources == null ? null : reply.resources[i];
            if (paths.contains(reply.apkPaths[i]) && file != null && !file.isEmpty() && file.length() < 1024
                    && file.charAt(0) != '/' && !file.endsWith("/") && !file.contains("..")
                    && file.indexOf('\0') < 0 && file.indexOf('\\') < 0
                    && reply.densities[i] >= 0 && reply.densities[i] <= 0xffff
                    && (resource == null || (resource.length() <= 256 && RESOURCE_NAME.matcher(resource).matches()))) {
                kept.add(i);
            }
        }
        final AppImageFiles out = new AppImageFiles();
        out.status = IDecodeService.STATUS_OK;
        out.files = new String[kept.size()];
        out.apkPaths = new String[kept.size()];
        out.densities = new int[kept.size()];
        out.resources = new String[kept.size()];
        for (int j = 0; j < kept.size(); j++) {
            final int i = kept.get(j);
            out.files[j] = reply.files[i];
            out.apkPaths[j] = reply.apkPaths[i];
            out.densities[j] = reply.densities[i];
            out.resources[j] = reply.resources == null ? null : reply.resources[i];
        }
        if (kept.size() != n) {
            Log.w(TAG, "app images: " + (n - kept.size()) + " entries of the resolver's answer left out");
        }
        return out;
    }

    // The bound resolver, bound now if it is not (waiting up to BIND_MS), or null.
    private IAppImagesResolver resolver() throws InterruptedException {
        final CountDownLatch bound;
        synchronized (mLock) {
            if (mResolver != null) return mResolver;
            if (mConnection == null) {
                final CountDownLatch latch = new CountDownLatch(1);
                final ServiceConnection connection = new ServiceConnection() {
                    @Override
                    public void onServiceConnected(ComponentName name, IBinder service) {
                        synchronized (mLock) {
                            if (mConnection == this) {
                                mResolver = IAppImagesResolver.Stub.asInterface(service);
                            }
                        }
                        latch.countDown();
                    }

                    @Override
                    public void onServiceDisconnected(ComponentName name) {
                        // The isolated process died (killed while idle): the binding is let go, so the next list binds
                        // a fresh one and waits for it, instead of finding no resolver.
                        boolean ours;
                        synchronized (mLock) {
                            ours = mConnection == this;
                        }
                        if (ours) drop();
                    }

                    @Override
                    public void onBindingDied(ComponentName name) {
                        drop();
                    }
                };
                final Intent intent = new Intent(mContext, AppImagesService.class);
                if (!mContext.bindService(intent, connection, Context.BIND_AUTO_CREATE)) {
                    return null;
                }
                mConnection = connection;
                mBound = latch;
            }
            bound = mBound;
        }
        // The latch of the binding that is pending, not one of an earlier binding (a resolver killed while idle).
        bound.await(BIND_MS, TimeUnit.MILLISECONDS);
        synchronized (mLock) {
            return mResolver;
        }
    }

    // Unbinds the resolver (its isolated process goes) so the next call starts a fresh one.
    private void drop() {
        final ServiceConnection connection;
        synchronized (mLock) {
            connection = mConnection;
            mConnection = null;
            mResolver = null;
            mBound = null;
        }
        if (connection != null) {
            try {
                mContext.unbindService(connection);
            } catch (RuntimeException ignored) {
                // Already gone.
            }
        }
    }
}
