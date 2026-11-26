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

/** One consecutive startup-failure streak, shared by both lanes with generation-scoped writers. */
final class VmRetry {
    private int mGeneration = -1, mSuccessfulGeneration = -1;
    private long mFailures, mFirstFailedAt = -1;
    private long mNextStart, mStartDelay = Decoder.BACKOFF_MIN;

    private void observe(int generation) {
        if (generation <= mGeneration) return;
        mGeneration = generation;
    }
    synchronized boolean mayStart(int generation, long now) {
        observe(generation);
        return generation == mGeneration && now >= mNextStart;
    }
    synchronized void failed(int generation, int current, long now) {
        if (generation != current || generation < mGeneration) return;
        observe(generation);
        if (mFirstFailedAt < 0) mFirstFailedAt = now;
        mFailures++;
        mNextStart = now + mStartDelay;
        mStartDelay = Math.min(mStartDelay * 2, Decoder.BACKOFF_MAX);
    }
    synchronized void started(int generation, int current) {
        if (generation != current || generation < mGeneration || generation <= mSuccessfulGeneration) return;
        answered(generation, current);
    }
    synchronized void answered(int generation, int current) {
        if (generation != current || generation < mGeneration) return;
        observe(generation);
        mSuccessfulGeneration = generation;
        mFailures = 0;
        mFirstFailedAt = -1;
        mStartDelay = Decoder.BACKOFF_MIN;
        mNextStart = 0;
    }
    synchronized String diagnostics(long now) {
        return "startup generation=" + mGeneration + " consecutive-failures=" + mFailures
                + " first-failed-uptime-ms=" + mFirstFailedAt + " retry-in-ms=" + Math.max(0, mNextStart - now) + " next-delay-ms=" + mStartDelay;
    }
}
