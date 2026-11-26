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

import static de.diamaneos.sanitizer.HostChecks.check;

final class MediaCloneChecks {
    static void run() {
        check("media clone: authenticated privileged provider keeps the clone user distinct",
                allowed(10159, 10159, MediaCloneRule.PACKAGE, true, true, true, 0, 10, true, true, 0), "10");
        check("media clone: another caller refused",
                !allowed(10177, 10159, MediaCloneRule.PACKAGE, true, true, true, 0, 10, true, true, 0), "refused");
        check("media clone: system uid app refused",
                !allowed(1000, 10159, "android", true, true, true, 0, 10, true, true, 0), "refused");
        check("media clone: full uid mismatch refused",
                !allowed(1010159, 10159, MediaCloneRule.PACKAGE, true, true, true, 10, 20, true, true, 10), "refused");
        check("media clone: non-clone user refused",
                !allowed(10159, 10159, MediaCloneRule.PACKAGE, true, true, true, 0, 11, false, true, 0), "refused");
        check("media clone: clone of another user refused",
                !allowed(10159, 10159, MediaCloneRule.PACKAGE, true, true, true, 0, 20, true, true, 5), "refused");
        check("media clone: clone without media sharing refused",
                !allowed(10159, 10159, MediaCloneRule.PACKAGE, true, true, true, 0, 10, true, false, 0), "refused");
        check("media clone: unprivileged package refused",
                !allowed(10159, 10159, MediaCloneRule.PACKAGE, true, true, false, 0, 10, true, true, 0), "refused");
        check("media clone: non-system package refused",
                !allowed(10159, 10159, MediaCloneRule.PACKAGE, true, false, true, 0, 10, true, true, 0), "refused");
        check("media clone: shared uid package refused",
                !allowed(10159, 10159, MediaCloneRule.PACKAGE, false, true, true, 0, 10, true, true, 0), "refused");
        check("media clone: another package name refused",
                !allowed(10159, 10159, "example.other", true, true, true, 0, 10, true, true, 0), "refused");
        check("media clone: provider of a secondary user may name its own sharing clone",
                allowed(510159, 510159, MediaCloneRule.PACKAGE, true, true, true, 5, 51, true, true, 5), "51");
    }

    private static boolean allowed(int uid, int expected, String pkg, boolean sole, boolean system,
            boolean privileged, int user, int named, boolean clone, boolean shared, int parent) {
        return MediaCloneRule.allows(uid, expected, pkg, sole, system, privileged, user, named,
                clone, shared, parent);
    }
}
