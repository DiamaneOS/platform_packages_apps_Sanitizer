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

package de.diamaneos.fuzz;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.stream.Stream;

import org.jacoco.core.data.IExecutionData;
import org.jacoco.core.instr.Instrumenter;
import org.jacoco.core.runtime.LoggerRuntime;
import org.jacoco.core.runtime.RuntimeData;

/**
 * A coverage-guided mutation fuzzer for plain Java parsers, on the tree's own JaCoCo (jacoco-core): the classes
 * under test are instrumented as they load, each input's probe hits are read back, and an input that reaches a probe
 * no earlier input reached joins the corpus. Mutations work on bytes (flips, interesting values, inserts, deletes,
 * splices, the target's dictionary). There is no Jazzer in the tree, so this stands in for it.
 *
 * <p>A target is a class with {@code public static void fuzz(byte[])}, which throws on a broken property, and
 * {@code static final String[] COVERED}, the class name prefixes to instrument, and optionally
 * {@code static final byte[][] DICTIONARY}. Every class of the target's package tree is loaded through the
 * instrumenting loader, so the target sees the instrumented classes.
 *
 * <pre>
 *   fuzz TARGET CORPUS SECONDS [PLATEAU_SECONDS [SEED]]   grows CORPUS, writes a failing input to CORPUS/../crash-*
 *   replay TARGET DIR...                                   runs every file, exit 1 on a failure
 *   cover TARGET DIR                                       prints the probes DIR reaches
 *   minimize TARGET OUT DIR...                             copies to OUT the smallest inputs that reach every probe
 * </pre>
 */
public final class CoverageFuzzer {
    private final Class<?> mTarget;
    private final Method mFuzz;
    private final RuntimeData mData = new RuntimeData();
    private final Map<Long, boolean[]> mSeen = new HashMap<>();
    private final Map<Long, String> mNames = new HashMap<>();
    private byte[][] mDictionary = new byte[0][];
    private int mSeenCount;

    private CoverageFuzzer(String target) throws Exception {
        LoggerRuntime runtime = new LoggerRuntime();
        runtime.startup(mData);
        Instrumenter instrumenter = new Instrumenter(runtime);
        ClassLoader parent = CoverageFuzzer.class.getClassLoader();
        String root = target.substring(0, target.indexOf('.', target.indexOf('.') + 1) + 1); // e.g. "de.diamaneos."
        // The covered prefixes are read from the target class loaded once without instrumentation.
        String[] covered = (String[]) Class.forName(target, true, parent).getDeclaredField("COVERED").get(null);
        ClassLoader loader = new InstrumentingLoader(parent, instrumenter, root, covered);
        mTarget = Class.forName(target, true, loader);
        mFuzz = mTarget.getMethod("fuzz", byte[].class);
        try {
            mDictionary = (byte[][]) mTarget.getDeclaredField("DICTIONARY").get(null);
        } catch (NoSuchFieldException e) {
            // no dictionary
        }
    }

    /** Child-first for the target's tree (de.diamaneos.*, this engine excepted), instrumenting the covered classes. */
    private static final class InstrumentingLoader extends ClassLoader {
        private final Instrumenter mInstrumenter;
        private final String mRoot;
        private final String[] mCovered;

        InstrumentingLoader(ClassLoader parent, Instrumenter instrumenter, String root, String[] covered) {
            super(parent);
            mInstrumenter = instrumenter;
            mRoot = root;
            mCovered = covered;
        }

        @Override
        protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {
            if (!name.startsWith(mRoot) || name.startsWith("de.diamaneos.fuzz.")) return super.loadClass(name, resolve);
            synchronized (getClassLoadingLock(name)) {
                Class<?> c = findLoadedClass(name);
                if (c == null) {
                    byte[] b;
                    try (InputStream in = getParent().getResourceAsStream(name.replace('.', '/') + ".class")) {
                        if (in == null) throw new ClassNotFoundException(name);
                        b = in.readAllBytes();
                        for (String p : mCovered) {
                            if (name.startsWith(p)) {
                                b = mInstrumenter.instrument(b, name);
                                break;
                            }
                        }
                    } catch (IOException e) {
                        throw new ClassNotFoundException(name, e);
                    }
                    c = defineClass(name, b, 0, b.length);
                }
                if (resolve) resolveClass(c);
                return c;
            }
        }
    }

    /** Runs one input. Returns null when it passed, else the failure. */
    private Throwable run(byte[] input) {
        try {
            mFuzz.invoke(null, (Object) input);
            return null;
        } catch (InvocationTargetException e) {
            return e.getCause();
        } catch (IllegalAccessException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Reads and clears the probes the last runs hit. Returns how many had never been hit before. */
    private int collect() {
        int[] fresh = {0};
        mData.collect(data -> {
            boolean[] hit = data.getProbesCopy();
            boolean[] seen = mSeen.computeIfAbsent(data.getId(), k -> new boolean[hit.length]);
            mNames.putIfAbsent(data.getId(), data.getName());
            for (int i = 0; i < hit.length && i < seen.length; i++) {
                if (hit[i] && !seen[i]) {
                    seen[i] = true;
                    fresh[0]++;
                }
            }
        }, info -> { }, true);
        mSeenCount += fresh[0];
        return fresh[0];
    }

    private int totalProbes() {
        int n = 0;
        for (boolean[] s : mSeen.values()) n += s.length;
        return n;
    }

    private static List<Path> files(Path dir) throws IOException {
        List<Path> out = new ArrayList<>();
        if (!Files.isDirectory(dir)) return out;
        try (Stream<Path> s = Files.list(dir)) {
            s.filter(Files::isRegularFile).sorted().forEach(out::add);
        }
        return out;
    }

    private static String sha1(byte[] b) {
        try {
            StringBuilder sb = new StringBuilder();
            for (byte x : MessageDigest.getInstance("SHA-1").digest(b)) sb.append(String.format("%02x", x));
            return sb.toString();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static final int[] INTS = {0, 1, 2, 3, 4, 7, 8, 16, 32, 64, 90, 127, 128, 180, 255, 256, 270, 1023, 1024,
            1025, 4096, 65535, 65536, 65537, 0x3fffffff, 0x40000000, 0x7fffffff, 0x80000000, 0xffffffff, -2, 1 << 20,
            (1 << 20) + 1, 8 << 20, (8 << 20) + 1, 32 << 20, (32 << 20) + 1, 256 << 20, 262144, 262145};

    private byte[] mutate(byte[] in, Random r, List<byte[]> corpus) {
        byte[] d = in;
        int rounds = 1 + (r.nextInt(4) == 0 ? r.nextInt(16) : r.nextInt(3));
        for (int k = 0; k < rounds; k++) {
            if (d.length == 0) d = new byte[] {(byte) r.nextInt()};
            int at = r.nextInt(d.length);
            switch (r.nextInt(11)) {
                case 0:
                    d = d.clone();
                    d[at] ^= (byte) (1 << r.nextInt(8));
                    break;
                case 1:
                    d = d.clone();
                    d[at] = (byte) r.nextInt();
                    break;
                case 2: {
                    d = d.clone();
                    int v = INTS[r.nextInt(INTS.length)];
                    if (r.nextBoolean()) v = -v;
                    putInt(d, r.nextBoolean() ? at & ~3 : at, v);
                    break;
                }
                case 3: {
                    d = d.clone();
                    int pos = r.nextBoolean() ? at & ~3 : at;
                    putInt(d, pos, getInt(d, pos) + r.nextInt(33) - 16);
                    break;
                }
                case 4: {
                    int n = 1 + r.nextInt(r.nextBoolean() ? 4 : 64);
                    byte[] e = new byte[d.length + n];
                    System.arraycopy(d, 0, e, 0, at);
                    for (int i = 0; i < n; i++) e[at + i] = (byte) r.nextInt();
                    System.arraycopy(d, at, e, at + n, d.length - at);
                    d = e;
                    break;
                }
                case 5: {
                    int n = Math.min(d.length - at, 1 + r.nextInt(r.nextBoolean() ? 4 : 256));
                    byte[] e = new byte[d.length - n];
                    System.arraycopy(d, 0, e, 0, at);
                    System.arraycopy(d, at + n, e, at, d.length - at - n);
                    d = e;
                    break;
                }
                case 6: {
                    // Copy a chunk within the input.
                    d = d.clone();
                    int from = r.nextInt(d.length);
                    int n = Math.min(Math.min(d.length - from, d.length - at), 1 + r.nextInt(32));
                    System.arraycopy(d, from, d, at, n);
                    break;
                }
                case 7: {
                    // Splice: this input's head, another one's tail.
                    byte[] o = corpus.get(r.nextInt(corpus.size()));
                    int cut = o.length == 0 ? 0 : r.nextInt(o.length);
                    byte[] e = new byte[at + o.length - cut];
                    System.arraycopy(d, 0, e, 0, at);
                    System.arraycopy(o, cut, e, at, o.length - cut);
                    d = e;
                    break;
                }
                case 8: {
                    if (mDictionary.length == 0) break;
                    byte[] t = mDictionary[r.nextInt(mDictionary.length)];
                    d = d.clone();
                    System.arraycopy(t, 0, d, at, Math.min(t.length, d.length - at));
                    break;
                }
                case 9:
                    d = java.util.Arrays.copyOf(d, r.nextInt(d.length + 1));
                    break;
                default: {
                    d = d.clone();
                    d[at] = (byte) new int[] {0, 1, 0x7f, 0x80, 0xff, 0xfe, 0x20, 0x7e}[r.nextInt(8)];
                    break;
                }
            }
        }
        return d.length > (4 << 20) ? java.util.Arrays.copyOf(d, 4 << 20) : d;
    }

    private static void putInt(byte[] d, int at, int v) {
        for (int i = 0; i < 4 && at + i < d.length; i++) d[at + i] = (byte) (v >>> (8 * i));
    }

    private static int getInt(byte[] d, int at) {
        int v = 0;
        for (int i = 0; i < 4 && at + i < d.length; i++) v |= (d[at + i] & 0xff) << (8 * i);
        return v;
    }

    private static String describe(Throwable t) {
        java.io.StringWriter w = new java.io.StringWriter();
        t.printStackTrace(new java.io.PrintWriter(w));
        return w.toString();
    }

    private int fuzz(Path corpusDir, long seconds, long plateauSeconds, long seed) throws IOException {
        Files.createDirectories(corpusDir);
        List<byte[]> corpus = new ArrayList<>();
        for (Path p : files(corpusDir)) {
            byte[] b = Files.readAllBytes(p);
            Throwable t = run(b);
            if (t != null) {
                System.out.println("FAIL corpus input " + p + ": " + describe(t));
                return 1;
            }
            collect();
            corpus.add(b);
        }
        if (corpus.isEmpty()) corpus.add(new byte[0]);
        long start = System.nanoTime();
        long lastNew = start;
        long lastReport = start;
        long execs = 0;
        Random r = new Random(seed);
        System.out.println("START corpus " + corpus.size() + " probes " + mSeenCount + "/" + totalProbes());
        while (true) {
            long now = System.nanoTime();
            if (now - start > seconds * 1_000_000_000L) break;
            if (plateauSeconds > 0 && now - lastNew > plateauSeconds * 1_000_000_000L) {
                System.out.println("PLATEAU no new probe for " + plateauSeconds + " s");
                break;
            }
            byte[] in = mutate(corpus.get(r.nextInt(corpus.size())), r, corpus);
            Throwable t = run(in);
            execs++;
            if (t != null) {
                Path crash = corpusDir.resolveSibling("crash-" + mTarget.getSimpleName() + "-" + sha1(in));
                Files.write(crash, in);
                System.out.println("FAIL " + crash + "\n" + describe(t));
                return 1;
            }
            if (collect() > 0) {
                corpus.add(in);
                Files.write(corpusDir.resolve(sha1(in)), in);
                lastNew = System.nanoTime();
            }
            if (now - lastReport > 30_000_000_000L) {
                lastReport = now;
                report(start, execs, corpus.size());
            }
        }
        report(start, execs, corpus.size());
        return 0;
    }

    private void report(long start, long execs, int corpus) {
        long s = Math.max(1, (System.nanoTime() - start) / 1_000_000_000L);
        System.out.println("STAT t=" + s + "s execs=" + execs + " exec/s=" + execs / s + " corpus=" + corpus
                + " probes=" + mSeenCount + "/" + totalProbes());
    }

    private int replay(List<Path> dirs) throws IOException {
        int n = 0;
        for (Path d : dirs) {
            for (Path p : files(d)) {
                Throwable t = run(Files.readAllBytes(p));
                n++;
                if (t != null) {
                    System.out.println("FAIL " + p + "\n" + describe(t));
                    return 1;
                }
            }
        }
        collect();
        System.out.println("REPLAY " + n + " inputs pass, probes " + mSeenCount + "/" + totalProbes());
        return 0;
    }

    private int cover(Path dir) throws IOException {
        int rc = replay(List.of(dir));
        List<Long> ids = new ArrayList<>(mSeen.keySet());
        ids.sort((a, b) -> mNames.get(a).compareTo(mNames.get(b)));
        for (long id : ids) {
            boolean[] s = mSeen.get(id);
            int hit = 0;
            for (boolean b : s) if (b) hit++;
            System.out.println("COVER " + mNames.get(id) + " " + hit + "/" + s.length);
        }
        return rc;
    }

    /** Smallest inputs first: each one that reaches a probe no smaller one reached is kept. */
    private int minimize(Path out, List<Path> dirs) throws IOException {
        List<Path> all = new ArrayList<>();
        for (Path d : dirs) all.addAll(files(d));
        all.sort((a, b) -> {
            try {
                int c = Long.compare(Files.size(a), Files.size(b));
                return c != 0 ? c : a.getFileName().compareTo(b.getFileName());
            } catch (IOException e) {
                throw new IllegalStateException(e);
            }
        });
        Files.createDirectories(out);
        int kept = 0;
        for (Path p : all) {
            byte[] b = Files.readAllBytes(p);
            Throwable t = run(b);
            if (t != null) {
                System.out.println("FAIL " + p + "\n" + describe(t));
                return 1;
            }
            if (collect() > 0) {
                Files.write(out.resolve(p.getFileName().toString().startsWith("seed-")
                        || p.getFileName().toString().startsWith("finding-") ? p.getFileName().toString() : sha1(b)), b);
                kept++;
            }
        }
        System.out.println("MINIMIZE kept " + kept + " of " + all.size() + ", probes " + mSeenCount + "/" + totalProbes());
        return 0;
    }

    public static void main(String[] args) throws Exception {
        if (args.length < 3) {
            System.err.println("usage: fuzz TARGET CORPUS SECONDS [PLATEAU [SEED]] | replay TARGET DIR... | cover TARGET DIR");
            System.exit(2);
        }
        CoverageFuzzer f = new CoverageFuzzer(args[1]);
        int rc;
        switch (args[0]) {
            case "fuzz":
                rc = f.fuzz(Path.of(args[2]), Long.parseLong(args[3]), args.length > 4 ? Long.parseLong(args[4]) : 0,
                        args.length > 5 ? Long.parseLong(args[5]) : System.nanoTime());
                break;
            case "replay": {
                List<Path> dirs = new ArrayList<>();
                for (int i = 2; i < args.length; i++) dirs.add(Path.of(args[i]));
                rc = f.replay(dirs);
                break;
            }
            case "cover":
                rc = f.cover(Path.of(args[2]));
                break;
            case "minimize": {
                List<Path> dirs = new ArrayList<>();
                for (int i = 3; i < args.length; i++) dirs.add(Path.of(args[i]));
                rc = f.minimize(Path.of(args[2]), dirs);
                break;
            }
            default:
                rc = 2;
        }
        System.out.flush();
        System.exit(rc);
    }

    /** For dictionaries: the bytes of an ASCII tag. */
    public static byte[] tag(String s) {
        return s.getBytes(StandardCharsets.US_ASCII);
    }

    static byte[] readAll(InputStream in) throws IOException {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        in.transferTo(o);
        return o.toByteArray();
    }
}
