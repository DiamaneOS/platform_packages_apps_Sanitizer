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

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import de.diamaneos.sanitizer.decode.DecodeChecksFuzz;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.net.URISyntaxException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.TreeMap;
import java.util.function.Consumer;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.stream.Stream;

import org.junit.Test;

/**
 * The fuzz targets' corpora as regression tests: every input the fuzzers kept (test/fuzz/corpus, packed into this
 * test's jar) runs through its target again, and the seeds from vm/proto.h must get their answers. A missing or
 * near-empty corpus fails the test.
 */
public final class FuzzCorpusTest {
    /** The corpus of one target: file name to bytes, from the jar (or the class folder) this test runs from. */
    static TreeMap<String, byte[]> corpus(String target) throws IOException, URISyntaxException {
        TreeMap<String, byte[]> out = new TreeMap<>();
        File src = new File(FuzzCorpusTest.class.getProtectionDomain().getCodeSource().getLocation().toURI());
        String prefix = target + "/";
        if (src.isFile()) {
            try (JarFile jar = new JarFile(src)) {
                for (Enumeration<JarEntry> e = jar.entries(); e.hasMoreElements(); ) {
                    JarEntry j = e.nextElement();
                    if (j.isDirectory() || !j.getName().startsWith(prefix)) continue;
                    try (InputStream in = jar.getInputStream(j)) {
                        out.put(j.getName(), in.readAllBytes());
                    }
                }
            }
        } else {
            Path dir = src.toPath().resolve(target);
            if (Files.isDirectory(dir)) {
                try (Stream<Path> s = Files.list(dir)) {
                    for (Path p : (Iterable<Path>) s::iterator) out.put(prefix + p.getFileName(), Files.readAllBytes(p));
                }
            }
        }
        assertTrue("corpus " + target + " holds only " + out.size() + " inputs", out.size() >= 10);
        return out;
    }

    static void replay(String target, Consumer<byte[]> f) throws Exception {
        List<String> failed = new ArrayList<>();
        TreeMap<String, byte[]> c = corpus(target);
        for (var e : c.entrySet()) {
            try {
                f.accept(e.getValue());
            } catch (AssertionError | RuntimeException x) {
                failed.add(e.getKey() + ": " + x);
            }
        }
        if (!failed.isEmpty()) fail(failed.size() + " of " + c.size() + " inputs fail: " + failed);
        System.out.println(target + ": " + c.size() + " inputs replayed");
    }

    @Test
    public void guestLinkCorpus() throws Exception {
        replay("guestlink", GuestLinkFuzz::fuzz);
    }

    @Test
    public void decodeChecksCorpus() throws Exception {
        replay("decodechecks", DecodeChecksFuzz::fuzz);
    }

    @Test
    public void seedsGetTheirAnswers() {
        for (FuzzSeeds.Seed s : FuzzSeeds.all()) {
            assertEquals(s.target + "/" + s.name, s.ok, FuzzSeeds.run(s));
        }
    }
}
