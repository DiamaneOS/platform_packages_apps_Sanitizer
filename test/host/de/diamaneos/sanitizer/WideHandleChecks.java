/* Copyright (C) 2026 DiamaneOS */
package de.diamaneos.sanitizer;

import static de.diamaneos.sanitizer.HostChecks.check;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicLong;

/** Explicit pixel storage survives cache and handle handoff without changing its charge. */
final class WideHandleChecks {
    private static byte[] reply(boolean wide) {
        int bytes = wide ? 48 : 24;
        ByteBuffer out = ByteBuffer.allocate(40 + bytes).order(ByteOrder.LITTLE_ENDIAN);
        out.putInt(GuestLink.REPLY_MAGIC).putInt(0).putInt(2).putInt(2).putInt(3).putInt(0)
                .putInt(bytes).putInt(wide ? 0x100 : 0);
        for (int pixel = 0; pixel < 6; pixel++) {
            if (wide) out.putShort((short) pixel).putShort((short) 0).putShort((short) 0).putShort((short) 0x3c00);
            else out.put((byte) pixel).put((byte) 0).put((byte) 0).put((byte) 255);
        }
        return out.putInt(GuestLink.END_MAGIC).putInt(0).array();
    }

    private static Decoder.Request request(Decoder decoder, int format) {
        byte[] file = {29, 31};
        if (!decoder.reserve("0/wide", file.length)) throw new AssertionError("input admission");
        Decoder.Request request = new Decoder.Request(GuestLink.OP_THUMBNAIL, 2, 3,
                file, file.length, file.length, "0/wide", true, HostChecks.FAR).forUser(0);
        request.c = format;
        return decoder.run(request);
    }

    static void run() {
        AtomicLong clock = new AtomicLong(1000);
        HostChecks.FakeVm vm = new HostChecks.FakeVm();
        vm.always = reply(true);
        Decoder decoder = new Decoder(vm, clock::get);
        Handles handles = new Handles(decoder, clock::get, 30000);
        Decoder.Request wide = request(decoder, 1);
        check("wide handle: complete eight-byte reply is charged exactly once",
                wide.status == 0 && wide.answer.pixelFormat == 1 && wide.answer.pixels.length == 48
                        && decoder.held() == 48, "held " + decoder.held());
        Handles.Held image = new Handles.Held(1000, 0, wide.answer.pixels, 2, 3, 2, 8);
        long handle = handles.add(image, wide);
        check("wide handle: exact first and last stripe bytes",
                handle != 0 && Arrays.equals(handles.stripe(handle, 1000, 0, false),
                        Arrays.copyOfRange(image.pixels, 0, 32))
                        && Arrays.equals(handles.stripe(handle, 1000, 1, false),
                        Arrays.copyOfRange(image.pixels, 32, 48)), "32 and16 bytes");
        check("wide handle: caller and index checks remain exact",
                handles.stripe(handle, 1001, 0, false) == null
                        && handles.stripe(handle, 1000, -1, false) == null
                        && handles.stripe(handle, 1000, 2, false) == null, "refused");
        image.gain = new byte[8];
        image.gainWidth = 1;
        image.gainHeight = 2;
        image.gainStripeRows = 1;
        check("wide handle: gain map stripes keep their independent four-byte format",
                handles.stripe(handle, 1000, 0, true).length == 4, "4 bytes");
        boolean fault = false;
        Handles.sCopyForTest = () -> { throw new OutOfMemoryError("copy fault"); };
        try { handles.stripe(handle, 1000, 0, false); }
        catch (OutOfMemoryError expected) { fault = true; }
        finally { Handles.sCopyForTest = null; }
        check("wide handle: failed stripe copy preserves the existing live charge",
                fault && decoder.held() == 48, "held " + decoder.held());
        handles.release(handle, 1000);
        decoder.clearCache();
        check("wide handle: last release returns the whole storage charge", decoder.held() == 0, "held " + decoder.held());

        wide = request(decoder, 1);
        vm.always = reply(false);
        Decoder.Request narrow = request(decoder, 0);
        check("wide cache: requested format distinguishes the same file and box",
                wide.status == 0 && wide.answer.pixelFormat == 1 && wide.answer.pixels.length == 48
                        && narrow.status == 0 && narrow.answer.pixelFormat == 0 && narrow.answer.pixels.length == 24,
                "separate typed replies");
        wide.releaseCharge();
        narrow.releaseCharge();
        decoder.clearCache();
        check("wide cache: both format variants release their actual storage",
                decoder.held() == 0, "held " + decoder.held());
    }

    private WideHandleChecks() { }
}
