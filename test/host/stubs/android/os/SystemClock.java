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

package android.os;

/** Host checks only: the one method of Android's SystemClock that Decoder uses, so it compiles with a plain JDK. */
public final class SystemClock {
    private SystemClock() {}
    public static final ThreadLocal<long[]> modelTime = new ThreadLocal<>();

    public static void sleep(long millis) {
        long[] model = modelTime.get();
        if (model != null) { model[0] += millis; return; }
        try { Thread.sleep(millis); } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
    }

    public static long uptimeMillis() {
        long[] model = modelTime.get();
        return model != null ? model[0] : System.nanoTime() / 1000000;
    }
}
