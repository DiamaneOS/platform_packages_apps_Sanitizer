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

import android.content.res.AssetManager;
import android.content.res.Configuration;
import android.content.res.Resources;
import android.content.res.XmlResourceParser;
import android.util.DisplayMetrics;
import android.util.TypedValue;

import de.diamaneos.sanitizer.decode.AppImageFiles;
import de.diamaneos.sanitizer.decode.AppImagesRequest;
import de.diamaneos.sanitizer.decode.IDecodeService;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * The clean icon cache's warm-up: which image files an app's splash screens and launcher icons name, in both night
 * modes and at the densities asked for. Runs in the decode service's isolated process ({@link AppImagesService}), on
 * the app's APKs handed over as open files, so neither the system server nor the decode service's main process
 * parses the app's resources. Only the resource table and the attributes of the app's XML drawables are read: every
 * reference to a drawable or mipmap is followed (bounded), and the bitmap files they end in are listed. Nothing is
 * inflated or decoded, and the image files themselves are never read.
 */
final class AppImages {
    private static final String TAG = "DecodeService";
    // How deep references are followed from one root, and how many files one app may name.
    private static final int MAX_DEPTH = 8;
    private static final int MAX_FILES = IDecodeService.MAX_APP_IMAGE_FILES;
    private static final int MAX_STEPS = 2048;

    // The splash attributes that can name an image (SplashscreenContentDrawer).
    private static final int[] SPLASH_ATTRS = {
        android.R.attr.windowSplashScreenAnimatedIcon,
        android.R.attr.windowSplashScreenBrandingImage,
        android.R.attr.windowBackground,
        android.R.attr.windowSplashscreenContent,
    };

    private AppImages() {}

    // The files found, in order, without repeats.
    private static final class Walk {
        final Set<String> seen = new LinkedHashSet<>();
        final List<String> apks = new ArrayList<>();
        final List<String> files = new ArrayList<>();
        final List<Integer> densities = new ArrayList<>();
        final List<String> resources = new ArrayList<>();
        int steps;
        String[] paths;
        int systemApks;

        void add(String apk, String file, int density, String resource) {
            if (seen.add(apk + '\u0000' + file + '\u0000' + density) && files.size() < MAX_FILES) {
                apks.add(apk);
                files.add(file);
                densities.add(density);
                resources.add(resource);
            }
        }
    }

    /**
     * Lists the files: {@code assets} holds the app's APKs (after the system's), {@code paths} names them in the order
     * they were added, {@code base} and {@code metrics} are the device's.
     */
    static AppImageFiles list(AssetManager assets, String[] paths, int systemApks, Configuration base,
            DisplayMetrics metrics, AppImagesRequest request) {
        final AppImageFiles reply = new AppImageFiles();
        reply.status = IDecodeService.STATUS_INVALID;
        if (request == null || request.packageName == null) return reply;
        final Walk walk = new Walk();
        walk.paths = paths;
        walk.systemApks = systemApks;
        for (int night : new int[] {Configuration.UI_MODE_NIGHT_NO, Configuration.UI_MODE_NIGHT_YES}) {
            final Configuration config = new Configuration(base);
            config.uiMode = (config.uiMode & ~Configuration.UI_MODE_NIGHT_MASK) | night;
            final Resources res;
            try {
                res = new Resources(assets, metrics, config);
            } catch (RuntimeException e) {
                continue;
            }
            final List<Integer> themes = new ArrayList<>();
            if (request.splashThemeName != null) {
                final int id = res.getIdentifier(request.splashThemeName, null, null);
                if (id != 0) themes.add(id);
            }
            if (request.themes != null) for (int t : request.themes) themes.add(t);
            for (int theme : themes) {
                try {
                    final Resources.Theme t = res.newTheme();
                    t.applyStyle(theme, true);
                    for (int attr : SPLASH_ATTRS) {
                        final TypedValue value = new TypedValue();
                        if (t.resolveAttribute(attr, value, true) && value.resourceId != 0) {
                            // The splash loads theme drawables without a density (the display's own).
                            follow(res, t, value.resourceId, 0, 0, walk);
                        }
                    }
                } catch (RuntimeException e) {
                    // A theme that does not resolve: its images are not listed.
                }
            }
            if (request.icons != null && request.densities != null) {
                for (int icon : request.icons) {
                    for (int density : request.densities) {
                        if (icon != 0 && density >= 0 && density <= 0xffff) {
                            follow(res, null, icon, density, 0, walk);
                        }
                    }
                }
            }
        }
        final int n = walk.files.size();
        reply.apkPaths = walk.apks.toArray(new String[n]);
        reply.files = walk.files.toArray(new String[n]);
        reply.resources = walk.resources.toArray(new String[n]);
        reply.densities = new int[n];
        for (int i = 0; i < n; i++) reply.densities[i] = walk.densities.get(i);
        reply.status = IDecodeService.STATUS_OK;
        return reply;
    }

    // Follows the drawable or mipmap {@code id} at {@code density} (0: the display's own): a bitmap file is listed with
    // the density a load sees, an XML drawable's references are followed at the same density.
    private static void follow(Resources res, Resources.Theme theme, int id, int density, int depth, Walk walk) {
        if (depth > MAX_DEPTH || walk.files.size() >= MAX_FILES || ++walk.steps > MAX_STEPS) return;
        final String type;
        try {
            type = res.getResourceTypeName(id);
        } catch (Resources.NotFoundException e) {
            return;
        }
        if (!"drawable".equals(type) && !"mipmap".equals(type)) return;
        final TypedValue value = new TypedValue();
        try {
            res.getValueForDensity(id, density, value, true);
        } catch (Resources.NotFoundException e) {
            return;
        }
        if (value.type != TypedValue.TYPE_STRING || value.string == null) return; // A colour: no file.
        final String file = value.string.toString();
        if (!file.endsWith(".xml")) {
            final String apk = apkPath(walk, value.assetCookie);
            String name;
            try {
                name = res.getResourceName(id);
            } catch (Resources.NotFoundException e) {
                name = null;
            }
            if (apk != null && file.indexOf('\u0000') < 0) {
                walk.add(apk, file, loadDensity(value.density, density, res.getDisplayMetrics().densityDpi), name);
            }
            return;
        }
        try (XmlResourceParser parser = res.getAssets().openXmlResourceParser(value.assetCookie, file)) {
            int event;
            while ((event = parser.next()) != XmlResourceParser.END_DOCUMENT) {
                if (++walk.steps > MAX_STEPS) return;
                if (event != XmlResourceParser.START_TAG) continue;
                for (int a = 0; a < parser.getAttributeCount(); a++) {
                    int ref = parser.getAttributeResourceValue(a, 0);
                    if (ref == 0 && theme != null) {
                        final String raw = parser.getAttributeValue(a);
                        if (raw != null && raw.startsWith("?")) {
                            ref = themeReference(theme, raw);
                        }
                    }
                    if (ref != 0) follow(res, theme, ref, density, depth + 1, walk);
                }
            }
        } catch (Exception e) {
            // A broken XML file: what was listed so far stays.
        }
    }

    // A resource value's density as Resources.loadDrawable hands it on for a load at {@code density} (0 for none): a
    // load at another density than the display's pretends the file was made for the display.
    static int loadDensity(int valueDensity, int density, int displayDpi) {
        if (density > 0 && valueDensity > 0 && valueDensity != TypedValue.DENSITY_NONE) {
            return valueDensity == density ? displayDpi : valueDensity * displayDpi / density;
        }
        return valueDensity;
    }

    private static int themeReference(Resources.Theme theme, String raw) {
        try {
            final TypedValue value = new TypedValue();
            final int attr = Integer.parseInt(raw.substring(1));
            return theme.resolveAttribute(attr, value, true) ? value.resourceId : 0;
        } catch (RuntimeException e) {
            return 0;
        }
    }

    // The path of the APK that holds the files of {@code cookie}: an APK of the app (cookies count the system's APKs
    // first), never one of the system's.
    private static String apkPath(Walk walk, int cookie) {
        final int index = cookie - 1 - walk.systemApks;
        return index >= 0 && index < walk.paths.length ? walk.paths[index] : null;
    }
}
