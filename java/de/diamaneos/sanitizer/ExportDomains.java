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

import java.util.LinkedHashMap;
import java.util.Map;

/** Separate VM runs for reusable APK assets and explicitly authorized item exports. */
final class ExportDomains {
    static final int APK_ASSETS = -2;
    static final int SHORTCUT_ITEM = -3;
    private final LinkedHashMap<String, Integer> mDomains = new LinkedHashMap<>(16, .75f, true);
    private int mNext = Owners.SYSTEM_OWN + 1;

    static boolean special(boolean systemServer, int forUid) {
        return systemServer && (forUid == APK_ASSETS || forUid == SHORTCUT_ITEM);
    }

    synchronized int owner(int user, int mode, String identity) {
        if (user < 0 || identity == null || identity.isEmpty() || identity.length() > 2048
                || (mode != APK_ASSETS && mode != SHORTCUT_ITEM)) {
            throw new SecurityException("export identity is incomplete");
        }
        final String key = user + "/" + mode + "/" + identity;
        final Integer kept = mDomains.get(key);
        if (kept != null) {
            return kept;
        }
        if (mNext == Integer.MAX_VALUE) {
            throw new SecurityException("export domains exhausted");
        }
        final int domain = mNext++;
        mDomains.put(key, domain);
        if (mDomains.size() > 1024) {
            mDomains.remove(mDomains.keySet().iterator().next());
        }
        return domain;
    }
}
