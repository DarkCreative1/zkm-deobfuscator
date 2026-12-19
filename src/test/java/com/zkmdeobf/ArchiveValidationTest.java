package com.zkmdeobf;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.objectweb.asm.tree.ClassNode;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Archive-validation tests against malformed, hostile and oversized inputs.
 * All jars are synthetic and built in a temporary directory; the resource
 * limits are injected small so the tests stay fast.
 */
class ArchiveValidationTest {

    @TempDir
    Path dir;

    private static final ClassIO.Limits TINY =
            new ClassIO.Limits(64, 256, 4);

    @Test
    void duplicateEntriesAreRejected() throws Exception {
        // ZipOutputStream refuses duplicate names, so build a jar with two
        // distinct same-length names and patch the second one's bytes to
        // collide with the first (local header and central directory alike).
        Path jar = dir.resolve("dup.jar");
        try (java.util.jar.JarOutputStream out =
                     new java.util.jar.JarOutputStream(Files.newOutputStream(jar))) {
            out.putNextEntry(new java.util.jar.JarEntry("a/A.class"));
            out.write(TestSupport.emptyClass("a/A"));
            out.closeEntry();
            out.putNextEntry(new java.util.jar.JarEntry("a/B.class"));
            out.write(TestSupport.emptyClass("a/B"));
            out.closeEntry();
        }
        byte[] bytes = Files.readAllBytes(jar);
        byte[] from = "a/B.class".getBytes(java.nio.charset.StandardCharsets.UTF_8);
        byte[] to = "a/A.class".getBytes(java.nio.charset.StandardCharsets.UTF_8);
        int patched = 0;
        for (int i = 0; i + from.length <= bytes.length; i++) {
            boolean match = true;
            for (int j = 0; j < from.length; j++)
                if (bytes[i + j] != from[j]) { match = false; break; }
            if (match) {
                System.arraycopy(to, 0, bytes, i, to.length);
                patched++;
                i += from.length - 1;
            }
        }
        assertTrue(patched >= 2, "expected the name in local header and central directory");
        Files.write(jar, bytes);

        IOException e = assertThrows(IOException.class, () -> ClassIO.readRaw(jar.toString()));
        assertTrue(e.getMessage().contains("duplicate"), e.getMessage());
        IOException e2 = assertThrows(IOException.class, () -> ClassIO.readJar(jar.toString()));
        assertTrue(e2.getMessage().contains("duplicate"), e2.getMessage());
    }

    @Test
    void parentTraversalEntryNamesAreRejected() throws Exception {
        Path jar = TestSupport.rawJar(dir, "traversal.jar",
                Map.of("../evil.class", TestSupport.emptyClass("evil")));
        IOException e = assertThrows(IOException.class, () -> ClassIO.readRaw(jar.toString()));
        assertTrue(e.getMessage().contains("traversal"), e.getMessage());
    }

    @Test
    void absoluteEntryNamesAreRejected() throws Exception {
        Path jar = TestSupport.rawJar(dir, "absolute.jar",
                Map.of("/abs.class", TestSupport.emptyClass("abs")));
        IOException e = assertThrows(IOException.class, () -> ClassIO.readRaw(jar.toString()));
        assertTrue(e.getMessage().contains("absolute"), e.getMessage());
    }

    @Test
    void backslashEntryNamesAreRejected() throws Exception {
        Path jar = TestSupport.rawJar(dir, "backslash.jar",
                Map.of("a\\b.class", TestSupport.emptyClass("a/b")));
        IOException e = assertThrows(IOException.class, () -> ClassIO.readRaw(jar.toString()));
        assertTrue(e.getMessage().contains("illegal"), e.getMessage());
    }

    @Test
    void entryCountLimitIsEnforcedOnAllEntries() throws Exception {
        Map<String, byte[]> entries = new LinkedHashMap<>();
        for (int i = 0; i < 5; i++)
            entries.put("f" + i + ".txt", new byte[]{1});
        Path jar = TestSupport.rawJar(dir, "many.jar", entries);
        IOException e = assertThrows(IOException.class,
                () -> ClassIO.readRaw(jar.toString(), TINY));
        assertTrue(e.getMessage().contains("entry limit"), e.getMessage());
        // Non-class entries count too, in readJar as well.
        IOException e2 = assertThrows(IOException.class,
                () -> ClassIO.readJar(jar.toString(), TINY));
        assertTrue(e2.getMessage().contains("entry limit"), e2.getMessage());
    }

    @Test
    void oversizedEntryIsRejected() throws Exception {
        Path jar = TestSupport.rawJar(dir, "big.jar",
                Map.of("big.bin", new byte[128]));
        IOException e = assertThrows(IOException.class,
                () -> ClassIO.readRaw(jar.toString(), TINY));
        assertTrue(e.getMessage().contains("too large"), e.getMessage());
    }

    @Test
    void totalSizeLimitIsEnforced() throws Exception {
        // Each entry fits the per-entry cap; only the running total exceeds.
        ClassIO.Limits limits = new ClassIO.Limits(128, 256, 10);
        Map<String, byte[]> entries = new LinkedHashMap<>();
        entries.put("a.bin", new byte[100]);
        entries.put("b.bin", new byte[100]);
        entries.put("c.bin", new byte[100]);
        Path jar = TestSupport.rawJar(dir, "total.jar", entries);
        IOException e = assertThrows(IOException.class,
                () -> ClassIO.readRaw(jar.toString(), limits));
        assertTrue(e.getMessage().contains("size limit"), e.getMessage());
    }

    @Test
    void malformedClassBytesAreRejectedWithEntryName() throws Exception {
        // Valid magic, unsupported class file version 99.
        byte[] bad = {(byte) 0xCA, (byte) 0xFE, (byte) 0xBA, (byte) 0xBE, 0, 0, 0, 99};
        Path jar = TestSupport.rawJar(dir, "malformed.jar", Map.of("bad/Bad.class", bad));
        IOException e = assertThrows(IOException.class, () -> ClassIO.readJar(jar.toString()));
        assertTrue(e.getMessage().contains("malformed class entry"), e.getMessage());
        assertTrue(e.getMessage().contains("bad/Bad.class"), e.getMessage());
    }

    @Test
    void boundaryEntryCountIsAccepted() throws Exception {
        // Exactly at the limit must pass; one over must fail.
        ClassIO.Limits exact = new ClassIO.Limits(64, 256, 2);
        Map<String, byte[]> entries = new LinkedHashMap<>();
        entries.put("a.txt", new byte[]{1});
        entries.put("b.txt", new byte[]{2});
        Path jar = TestSupport.rawJar(dir, "exact.jar", entries);
        assertEquals(2, ClassIO.readRaw(jar.toString(), exact).size());
    }

    @Test
    void validJarRoundTripsThroughAtomicWrite() throws Exception {
        Map<String, byte[]> entries = new LinkedHashMap<>();
        entries.put("z/Z.class", TestSupport.emptyClass("z/Z"));
        entries.put("a/A.class", TestSupport.emptyClass("a/A"));
        entries.put("data.txt", "hello".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        Path target = dir.resolve("out.jar");
        ClassIO.writeJarAtomic(target, entries);
        Map<String, ClassNode> read = ClassIO.readJar(target.toString());
        assertEquals(2, read.size());
        assertTrue(read.containsKey("a/A.class"));
        assertTrue(read.containsKey("z/Z.class"));
        Map<String, byte[]> raw = ClassIO.readRaw(target.toString());
        assertEquals(3, raw.size());
        assertEquals("hello", new String(raw.get("data.txt"),
                java.nio.charset.StandardCharsets.UTF_8));
    }
}
