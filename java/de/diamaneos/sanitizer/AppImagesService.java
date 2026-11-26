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
import android.content.res.AssetManager;
import android.content.res.Configuration;
import android.os.IBinder;
import android.os.ParcelFileDescriptor;
import android.util.DisplayMetrics;
import android.util.Log;

import de.diamaneos.sanitizer.decode.AppImageFiles;
import de.diamaneos.sanitizer.decode.AppImagesRequest;
import de.diamaneos.sanitizer.decode.IDecodeService;

import java.io.File;
import java.io.FileDescriptor;
import java.io.IOException;
import java.lang.reflect.Array;
import java.lang.reflect.Method;

/**
 * The clean icon cache's resolver, in an isolated process of its own: no permissions, no reach into the decode
 * service's state or its VM. It opens the app's APKs itself, read-only, by the paths the decode service names (the
 * isolated app domain may read APKs, apk_data_file). A hostile resource table or XML drawable can at worst crash this
 * process, which the decode service restarts, or make it answer wrongly, which the decode service checks
 * (AppImagesClient). Only the decode service binds it (not exported).
 */
public final class AppImagesService extends Service {
    private static final String TAG = "DecodeService";

    @Override
    public IBinder onBind(Intent intent) {
        return mBinder;
    }

    private final IAppImagesResolver.Stub mBinder = new IAppImagesResolver.Stub() {
        @Override
        public AppImageFiles resolve(AppImagesRequest request, String[] paths, Configuration config,
                int densityDpi) {
            final AppImageFiles none = new AppImageFiles();
            none.status = IDecodeService.STATUS_INVALID;
            if (paths == null || paths.length == 0 || paths.length > 64 || config == null) return none;
            final ParcelFileDescriptor[] apks = new ParcelFileDescriptor[paths.length];
            try {
                for (int i = 0; i < paths.length; i++) {
                    if (!apkPath(paths[i])) return none;
                    apks[i] = ParcelFileDescriptor.open(new File(paths[i]), ParcelFileDescriptor.MODE_READ_ONLY);
                }
                // The app's APKs after the system's, as an app's own resources are (hidden APIs: this app is
                // platform-signed).
                final Class<?> apkAssets = Class.forName("android.content.res.ApkAssets");
                final Method loadFromFd = apkAssets.getMethod("loadFromFd", FileDescriptor.class, String.class,
                        int.class, Class.forName("android.content.res.loader.AssetsProvider"));
                final Class<?> builderClass = Class.forName("android.content.res.AssetManager$Builder");
                final Object builder = builderClass.getConstructor().newInstance();
                final Method add = builderClass.getMethod("addApkAssets", apkAssets);
                for (int i = 0; i < apks.length; i++) {
                    add.invoke(builder, loadFromFd.invoke(null, apks[i].getFileDescriptor(), paths[i], 0, null));
                }
                final AssetManager assets = (AssetManager) builderClass.getMethod("build").invoke(builder);
                final Object system = AssetManager.class.getMethod("getSystem").invoke(null);
                final int systemApks = Array.getLength(AssetManager.class.getMethod("getApkAssets").invoke(system));
                final DisplayMetrics metrics = new DisplayMetrics();
                metrics.setToDefaults();
                metrics.densityDpi = densityDpi;
                metrics.density = densityDpi / (float) DisplayMetrics.DENSITY_DEFAULT;
                metrics.scaledDensity = metrics.density;
                return AppImages.list(assets, paths, systemApks, config, metrics, request);
            } catch (IOException | ReflectiveOperationException | RuntimeException e) {
                Log.w(TAG, "app images not resolved: " + e);
                return none;
            } finally {
                for (ParcelFileDescriptor apk : apks) {
                    try {
                        if (apk != null) apk.close();
                    } catch (IOException ignored) {
                        // Closed.
                    }
                }
            }
        }
    };

    // An absolute path of an APK file, without "." or ".." parts.
    private static boolean apkPath(String path) {
        return path != null && path.startsWith("/") && path.endsWith(".apk") && !path.contains("/../")
                && !path.contains("/./") && !path.contains("//");
    }
}
