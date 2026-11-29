/* Copyright (C) 2026 DiamaneOS */
package de.diamaneos.sanitizer;

import de.diamaneos.sanitizer.decode.DecodeChecks;
import de.diamaneos.sanitizer.decode.Frames;

/** Edges of the decode contract: what a request or a reply may not hold, however the rest of it looks. */
final class ContractChecks {
    private static int passed, failed;

    private static void check(boolean ok, String what) {
        if (ok) passed++;
        else {
            failed++;
            System.out.println("FAIL " + what);
        }
    }

    // A window reply of one frame of 4 x 4 pixels (of 3) that echoes `first`.
    private static Frames window(int first) {
        Frames f = new Frames();
        f.status = 0;
        f.width = 4;
        f.height = 4;
        f.frameCount = 1;
        f.durations = new int[] {40};
        f.colorSpace = 0;
        f.stripeRows = 4;
        f.handle = 1;
        f.firstFrame = first;
        f.totalFrames = 3;
        return f;
    }

    static void run() {
        // A thumbnail asks for plain, wide or straight pixels, never wide straight ones.
        check(GuestLink.thumbnailFormatOk(0) && GuestLink.thumbnailFormatOk(1) && GuestLink.thumbnailFormatOk(2)
                && !GuestLink.thumbnailFormatOk(3) && !GuestLink.thumbnailFormatOk(-1)
                && !GuestLink.thumbnailFormatOk(7), "thumbnail pixel formats");
        // A window that starts before the first frame, or a band before the first row, is no reply to anything asked.
        check(DecodeChecks.check(window(1), 4, 4, 1, 1, 0) == null, "a window of the second frame is a reply");
        check(DecodeChecks.check(window(-1), 4, 4, -1, 1, 0) != null, "a window before the first frame is none");
        // A band reply of 6 rows from the "row" -2 of a frame 4 rows high.
        Frames band = window(0);
        band.height = 6;
        band.frameHeight = 4;
        band.stripeRows = 6;
        check(DecodeChecks.check(band, 8, 8, 0, 1, 0) != null, "a band reply is no window reply");
        check(DecodeChecks.check(band, 8, 8, 0, 1, -1) != null, "a band before the first row is none");
        Frames first = window(0);
        first.frameHeight = 4;
        check(DecodeChecks.check(first, 8, 8, 0, 1, 1) == null, "a band of the first row is a reply");
        System.out.println("CONTRACT pass=" + passed + " fail=" + failed);
        if (failed != 0) throw new AssertionError("contract checks failed");
    }

    private ContractChecks() {
    }
}
