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

/** The single additional direct-caller rule for authenticated shared-media providers. */
final class MediaCloneRule {
    static final String PACKAGE = "com.android.providers.media.module";
    private MediaCloneRule() { }

    static boolean allows(int callerUid, int packageUid, String packageName, boolean solePackage,
            boolean system, boolean privileged, int callerUser, int namedUser, boolean clone,
            boolean mediaShared, int parentUser) {
        return callerUid >= 0 && callerUid % 100000 != 1000 && callerUid == packageUid
                && callerUid / 100000 == callerUser && PACKAGE.equals(packageName) && solePackage
                && system && privileged && namedUser >= 0 && namedUser != callerUser
                && clone && mediaShared && parentUser == callerUser;
    }
}
