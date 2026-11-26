// Copyright (C) 2026 DiamaneOS
package de.diamaneos.sanitizer;

/** Gate quota identity comes from the authenticated server and its captured delegate. */
final class QuotaLanes {
    static String of(int user, String named, boolean server, int callerUid, int forUid) {
        if (server && named != null && named.startsWith("?gate:")) {
            return "?gate:uid" + (forUid >= 0 ? forUid : callerUid);
        }
        if (server && forUid == ExportDomains.SHORTCUT_ITEM && named != null && named.startsWith("?shortcut:")) {
            final int nonce = named.indexOf('/');
            if (nonce > 0) {
                return named.substring(0, nonce);
            }
        }
        return user + "/" + (named == null ? "" : named);
    }
}
