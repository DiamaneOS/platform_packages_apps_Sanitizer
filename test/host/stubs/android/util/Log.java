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

package android.util;

/** Host checks only: Android's Log as Decoder uses it, quiet, so it compiles with a plain JDK. */
public final class Log {
    /** Told every warning line (tag, message) while set: a check reads what the service logs. */
    public static volatile java.util.function.BiConsumer<String, String> sWarnings;

    private Log() {}

    public static int i(String tag, String msg) {
        return 0;
    }

    public static int w(String tag, String msg) {
        java.util.function.BiConsumer<String, String> sink = sWarnings;
        if (sink != null) sink.accept(tag, msg);
        return 0;
    }

    public static int w(String tag, String msg, Throwable t) { return w(tag, msg); }

    public static int e(String tag, String msg) {
        return 0;
    }

    public static int e(String tag, String msg, Throwable t) {
        return 0;
    }
}
