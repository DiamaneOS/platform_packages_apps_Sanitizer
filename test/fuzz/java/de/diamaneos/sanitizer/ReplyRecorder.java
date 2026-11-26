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

import java.io.IOException;
import java.net.StandardProtocolFamily;
import java.net.UnixDomainSocketAddress;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.SocketChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Stream;

/**
 * Records what the real VM program answers, as GuestLinkFuzz seeds: decoder_vm_hosttest (the VM's /init built for the
 * build machine, its broker on a Unix socket) is asked for a probe, a thumbnail, the metadata, the frames and a
 * region of each image in a folder, and every reply is written as it came, in GuestLinkFuzz's raw mode with the
 * request that got it.
 *
 * <p>{@code java ... de.diamaneos.sanitizer.ReplyRecorder SOCKET IMAGE_DIR OUT_DIR [MAX_REPLY_BYTES]}
 */
public final class ReplyRecorder {
    private ReplyRecorder() {}

    static void readFully(SocketChannel ch, ByteBuffer b) throws IOException {
        while (b.hasRemaining()) {
            if (ch.read(b) < 0) throw new IOException("the broker closed the connection");
        }
    }

    /** Sends one request and returns the reply's bytes: header, payload, trailer. */
    static byte[] ask(SocketChannel ch, int op, int[] args, byte[] file) throws IOException {
        ByteBuffer rq = ByteBuffer.allocate(GuestLink.HEADER_BYTES + file.length).order(ByteOrder.LITTLE_ENDIAN);
        rq.putInt(GuestLink.REQUEST_MAGIC).putInt(op).putInt(args[0]).putInt(args[1]).putInt(file.length)
                .putInt(args[2]).putInt(args[3]).putInt(args[4]).put(file).flip();
        while (rq.hasRemaining()) ch.write(rq);
        ByteBuffer h = ByteBuffer.allocate(GuestLink.HEADER_BYTES).order(ByteOrder.LITTLE_ENDIAN);
        readFully(ch, h);
        long payload = h.getInt(24) & 0xffffffffL;
        if (payload > (64 << 20)) throw new IOException("payload of " + payload);
        ByteBuffer rest = ByteBuffer.allocate((int) payload + GuestLink.END_BYTES);
        readFully(ch, rest);
        byte[] all = new byte[GuestLink.HEADER_BYTES + rest.capacity()];
        System.arraycopy(h.array(), 0, all, 0, GuestLink.HEADER_BYTES);
        System.arraycopy(rest.array(), 0, all, GuestLink.HEADER_BYTES, rest.capacity());
        return all;
    }

    public static void main(String[] args) throws Exception {
        Path socket = Path.of(args[0]);
        Path images = Path.of(args[1]);
        Path out = Path.of(args[2]);
        long max = args.length > 3 ? Long.parseLong(args[3]) : 1 << 20;
        Files.createDirectories(out);
        List<Path> files = new ArrayList<>();
        try (Stream<Path> s = Files.list(images)) {
            s.filter(Files::isRegularFile).filter(p -> {
                try {
                    return Files.size(p) <= (8 << 20);
                } catch (IOException e) {
                    return false;
                }
            }).sorted().forEach(files::add);
        }
        int written = 0;
        // Ops in GuestLinkFuzz.OPS order: ping 0, probe 1, thumbnail 2, metadata 3, hook 4, frames 5, region 6.
        int[][] asks = {
            {1, GuestLink.OP_PROBE, 1, 1, 0, 0, 0},
            {2, GuestLink.OP_THUMBNAIL, 192, 128, 0, 0, 0},
            {3, GuestLink.OP_METADATA, 1, 1, 0, 0, 0},
            {5, GuestLink.OP_FRAMES, 96, 96, 0, 0, 0},
            {6, GuestLink.OP_REGION, 0, 0, 64, 48, 2},
        };
        for (Path f : files) {
            byte[] file = Files.readAllBytes(f);
            try (SocketChannel ch = SocketChannel.open(StandardProtocolFamily.UNIX)) {
                ch.connect(UnixDomainSocketAddress.of(socket));
                for (int[] a : asks) {
                    byte[] reply = ask(ch, a[1], new int[] {a[2], a[3], a[4], a[5], a[6]}, file);
                    if (reply.length > max) continue;
                    FuzzSeeds.B seed = new FuzzSeeds.B().u8(1 | 1 << 3).u16(0xffff).u8(a[0]);
                    if (a[1] == GuestLink.OP_REGION) {
                        seed.u16(a[2]).u16(a[3]).u16(a[4] - 1).u16(a[5] - 1).u8(a[6] - 1);
                    } else {
                        seed.u8(2).u16(a[2] - 1).u8(2).u16(a[3] - 1);
                    }
                    // The recorded file goes in the plan's place: GuestLinkFuzz sends its own fixed file instead.
                    byte[] data = seed.bytes(reply).get();
                    int ok = GuestLinkFuzz.run(data);
                    StringBuilder name = new StringBuilder("rec-");
                    for (byte x : MessageDigest.getInstance("SHA-1").digest(data)) name.append(String.format("%02x", x));
                    Files.write(out.resolve(name.toString()), data);
                    written++;
                    System.out.println(f.getFileName() + " op " + a[1] + ": status " + ByteBuffer.wrap(reply)
                            .order(ByteOrder.LITTLE_ENDIAN).getInt(4) + ", " + reply.length + " bytes, ok " + ok);
                }
            } catch (IOException e) {
                System.out.println(f.getFileName() + ": " + e);
            }
        }
        System.out.println("RECORDED " + written);
    }
}
