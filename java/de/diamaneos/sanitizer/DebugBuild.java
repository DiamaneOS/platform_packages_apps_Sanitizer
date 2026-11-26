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

import android.os.Build;
import android.os.SystemProperties;

/**
 * Whether this is a debuggable build (ro.debuggable is 1: userdebug or eng), as an app can tell. An app may not read
 * ro.debuggable itself (its SELinux label is for userdebug_or_eng), so a direct read answers false even on a
 * userdebug build. The zygote reads it into Build.IS_DEBUGGABLE before any app starts, so that value is used (a field
 * kept for apps that use it), and when it cannot be reached, the build type, which a user build always gives as
 * "user". Test switches below honour nothing on a user build.
 */
final class DebugBuild {
    private DebugBuild() {}

    static boolean debuggable() {
        try {
            return Build.class.getField("IS_DEBUGGABLE").getBoolean(null);
        } catch (ReflectiveOperationException | RuntimeException e) {
            return "userdebug".equals(Build.TYPE) || "eng".equals(Build.TYPE);
        }
    }

    // A test holds the decoder VM down until this time (seconds since the epoch), debuggable builds only. For example
    // adb shell setprop debug.diamaneos.decoder.down_until $(($(adb shell date +%s) + 60)) holds it for a minute.
    static final String DOWN_UNTIL = "debug.diamaneos.decoder.down_until";

    // A test compares the old single lane with the two lanes: "1" here (set before the service starts) gives one lane
    // and one vCPU. Debuggable builds only.
    static final String SINGLE_LANE = "debug.diamaneos.decoder.single_lane";

    /** Debuggable builds only: whether a test asked for the single lane. Never on a user build. */
    static boolean singleLaneForTest() {
        return debuggable() && SystemProperties.getBoolean(SINGLE_LANE, false);
    }

    // A test lowers the decoder's idle restart limits (Decoder.Limits), debuggable builds only: recycle a run after so
    // many images or seconds, and allow a restart when idle so many seconds after the last. Read at each idle check,
    // so they take effect at once. Empty: the built-in limits.
    static final String RECYCLE_IMAGES = "debug.diamaneos.decoder.recycle_images";
    static final String RECYCLE_AGE_S = "debug.diamaneos.decoder.recycle_age_s";
    static final String IDLE_RESTART_GAP_S = "debug.diamaneos.decoder.idle_restart_gap_s";

    /** The decoder's idle restart limits: the built-in ones, lowered by a test on debuggable builds only. */
    static Decoder.Limits decoderLimits() {
        if (!debuggable()) return Decoder.DEFAULT_LIMITS;
        final Decoder.Limits d = Decoder.DEFAULT_LIMITS;
        return new Decoder.Limits() {
            @Override public long recycleAgeMillis() {
                long s = SystemProperties.getLong(RECYCLE_AGE_S, 0);
                return s > 0 ? Math.min(s * 1000, d.recycleAgeMillis()) : d.recycleAgeMillis();
            }

            @Override public int recycleImages() {
                int n = SystemProperties.getInt(RECYCLE_IMAGES, 0);
                return n > 0 ? Math.min(n, d.recycleImages()) : d.recycleImages();
            }

            @Override public long idleRestartGapMillis() {
                long s = SystemProperties.getLong(IDLE_RESTART_GAP_S, 0);
                return s > 0 ? Math.min(s * 1000, d.idleRestartGapMillis()) : d.idleRestartGapMillis();
            }
        };
    }

    /** Debuggable builds only: timing lines per request in the log (lane, queue wait, VM time). */
    static boolean timingLog() {
        return debuggable();
    }

    // Root selects one transient startup phase for the runtime proof, never honored on a user build.
    static final String FAIL_START = "debug.diamaneos.decoder.fail_start";

    static String[] startupFaultParams() {
        if (!debuggable()) return new String[0];
        String phase = SystemProperties.get(FAIL_START, "");
        if ("before-handler".equals(phase)) return new String[] {"diamaneos.debug.fail_before_handler"};
        if ("create".equals(phase)) return new String[] {"diamaneos.debug.fail_create"};
        if ("before-child".equals(phase)) return new String[] {"diamaneos.debug.fail_spawn"};
        return new String[0];
    }

    /** Debuggable builds only: whether a test holds the decoder VM down now. Never on a user build. */
    static boolean vmHeldDown() {
        if (!debuggable()) return false;
        long until = SystemProperties.getLong(DOWN_UNTIL, 0);
        return until > 0 && System.currentTimeMillis() / 1000 < until;
    }
}
