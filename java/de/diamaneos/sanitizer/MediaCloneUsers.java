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

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.os.Binder;
import android.os.UserHandle;
import android.os.UserManager;

/** Resolves the caller and clone relationship from trusted package and user services on every request. */
final class MediaCloneUsers {
    private MediaCloneUsers() { }

    static boolean allows(Context context, int callerUid, int namedUser) {
        final int callerUser = UserHandle.getUserHandleForUid(callerUid).getIdentifier();
        if (namedUser < 0 || namedUser == callerUser) return false;
        final long token = Binder.clearCallingIdentity();
        try {
            final PackageManager pm = context.getPackageManager();
            final String[] packages = pm.getPackagesForUid(callerUid);
            if (packages == null || packages.length != 1 || !MediaCloneRule.PACKAGE.equals(packages[0])) {
                return false;
            }
            final ApplicationInfo app = pm.getApplicationInfoAsUser(MediaCloneRule.PACKAGE, 0,
                    UserHandle.getUserHandleForUid(callerUid));
            if (app.uid != callerUid || (app.flags & ApplicationInfo.FLAG_SYSTEM) == 0
                    || !app.isPrivilegedApp()) return false;
            final UserHandle named = UserHandle.of(namedUser);
            final UserManager users = context.getSystemService(UserManager.class);
            final UserHandle parent = users.getProfileParent(named);
            final UserManager profile = context.createContextAsUser(named, 0)
                    .getSystemService(UserManager.class);
            return MediaCloneRule.allows(callerUid, app.uid, app.packageName, true, true, true,
                    callerUser, namedUser, profile.isCloneProfile(),
                    users.getUserProperties(named).isMediaSharedWithParent(),
                    parent == null ? -1 : parent.getIdentifier());
        } catch (PackageManager.NameNotFoundException | RuntimeException e) {
            return false;
        } finally {
            Binder.restoreCallingIdentity(token);
        }
    }
}
