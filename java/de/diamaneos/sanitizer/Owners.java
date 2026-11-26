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

/**
 * Whose image a request is (its owner user) and whether it is shared, decided from who calls (never from a field the
 * caller chooses alone):
 *
 * <ul>
 *   <li>The system server (its own process, not merely the system uid: DecodeService tells them apart) decodes for
 *       itself or for an app ({@code forUid}). For an app the image is of that app's user, or of another user the
 *       system server names when that user is in the app's profile group (a work profile, Private Space) or the app
 *       may act for every user: the system server checked the app's access first. Its own work names the user whose
 *       image it is, or none: then it is of {@link #SYSTEM_OWN}, a domain kept apart from every user's.</li>
 *   <li>SystemUI of user 0 shows every user's content: it must name the owner of each request.</li>
 *   <li>A launcher may name a profile of its user. Any other caller asks for its own user.</li>
 * </ul>
 *
 * Shared (may go into a VM run that holds another user's per-user content under the restart rules): SystemUI's, and
 * the system server's own or done for SystemUI. Everything else is per-user content of its owner. Plain Java, tested
 * on the host.
 */
final class Owners {
    /**
     * The owner of the system server's own work that names no user: none of the users, so it never shares a VM run
     * with a user's per-user content and a run it went into never takes one. Above every Android user id.
     */
    static final int SYSTEM_OWN = 100_000;

    /** Who calls. */
    enum Caller { SYSTEM_SERVER, SYSTEMUI, LAUNCHER, APP }

    /** What the service knows of users and apps. */
    interface Users {
        /** The user a profile belongs to, -1 for a user that is no profile. */
        int profileParent(int user);

        /** True when {@code uid} may act for every user (INTERACT_ACROSS_USERS_FULL). */
        boolean actsForAllUsers(int uid);

        /** The user of {@code uid}. */
        int userOf(int uid);
    }

    /** A request whose owner the caller may not name. */
    static final class Refused extends SecurityException {
        Refused(String why) {
            super(why);
        }
    }

    private Owners() {
    }

    /**
     * The owner user of a request of {@code caller} (of {@code callerUser}) that names {@code asked} (below 0: none)
     * for the app {@code forUid} (below 0: none, only the system server's counts). Refused with the reason when the
     * caller may not say so.
     */
    static int decide(Caller caller, int callerUser, int asked, int forUid, Users users) {
        if (asked >= SYSTEM_OWN) {
            throw new Refused("names a reserved user domain");
        }
        if (caller == Caller.SYSTEM_SERVER && forUid >= 0) {
            final int app = users.userOf(forUid);
            if (asked < 0 || asked == app) return app;
            if (sameProfileGroup(asked, app, users) || users.actsForAllUsers(forUid)) return asked;
            throw new Refused("names user " + asked + " for an app of user " + app);
        }
        if (caller == Caller.SYSTEM_SERVER) {
            return asked >= 0 ? asked : SYSTEM_OWN;
        }
        if (caller == Caller.SYSTEMUI) {
            if (asked >= 0) return asked;
            throw new Refused("names no owner user");
        }
        if (asked < 0 || asked == callerUser) return callerUser;
        if (caller == Caller.LAUNCHER && users.profileParent(asked) == callerUser) return asked;
        throw new Refused("names user " + asked + ", not its own");
    }

    /** Whether a request is shared: {@code forUidIsSystemUi} when the system server decodes for SystemUI. */
    static boolean shared(Caller caller, int forUid, boolean forUidIsSystemUi) {
        if (caller == Caller.SYSTEMUI) return true;
        return caller == Caller.SYSTEM_SERVER && (forUid < 0 || forUidIsSystemUi);
    }

    // Two users of one profile group: a user and its profiles, or two profiles of one user.
    private static boolean sameProfileGroup(int a, int b, Users users) {
        return group(a, users) == group(b, users);
    }

    private static int group(int user, Users users) {
        final int parent = users.profileParent(user);
        return parent >= 0 ? parent : user;
    }
}
