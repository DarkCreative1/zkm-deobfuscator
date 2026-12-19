package com.zkmdeobf;

import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Label;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

/**
 * Shared helpers for the JUnit suite: subprocess CLI runs, synthetic jar
 * construction with ASM, and fixture copying. Everything here builds its own
 * fixtures in temporary directories; no third-party code is ever executed.
 */
final class TestSupport implements Opcodes {

    private TestSupport() {}

    record CliResult(int exitCode, String output) {}

    /** Classpath for spawning tool subprocesses (set by the Gradle test task). */
    static String testClasspath() {
        return System.getProperty("zkm.test.classpath", System.getProperty("java.class.path"));
    }

    static Process startMain(String... args) throws IOException {
        String javaBin = Path.of(System.getProperty("java.home"), "bin", "java").toString();
        List<String> cmd = new ArrayList<>();
        cmd.add(javaBin);
        String agent = jacocoAgentArg("cli");
        if (agent != null) cmd.add(agent);
        cmd.add("-cp");
        cmd.add(testClasspath());
        cmd.add("com.zkmdeobf.Main");
        cmd.addAll(Arrays.asList(args));
        return new ProcessBuilder(cmd).redirectErrorStream(true).start();
    }

    /**
     * Returns the {@code -javaagent} argument that instruments a subprocess
     * for JaCoCo, or null when coverage is not enabled (the Gradle build sets
     * {@code zkm.jacoco.agent} only under {@code -Pcoverage}). Subprocesses
     * append to per-kind exec files that the Jacoco report merges, so CLI and
     * corpus-suite coverage is included in the report.
     */
    static String jacocoAgentArg(String execName) {
        String agent = System.getProperty("zkm.jacoco.agent");
        if (agent == null || agent.isBlank()) return null;
        String dir = System.getProperty("zkm.jacoco.execDir", "build/jacoco/subprocess");
        try {
            Files.createDirectories(Path.of(dir));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        return "-javaagent:" + agent + "=destfile="
                + Path.of(dir, execName + ".exec").toAbsolutePath() + ",append=true";
    }

    /** Runs the CLI in a subprocess, draining the pipe concurrently. */
    static CliResult runMain(long timeoutSeconds, String... args) throws Exception {
        Process p = startMain(args);
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        Thread drain = new Thread(() -> {
            try (InputStream in = p.getInputStream()) {
                in.transferTo(buf);
            } catch (Exception ignored) {
            }
        });
        drain.setDaemon(true);
        drain.start();
        boolean done = p.waitFor(timeoutSeconds, TimeUnit.SECONDS);
        if (!done) {
            p.destroyForcibly();
            throw new AssertionError("CLI timed out after " + timeoutSeconds + "s");
        }
        drain.join(5000);
        return new CliResult(p.exitValue(),
                buf.toString(java.nio.charset.StandardCharsets.UTF_8).replace("\r", ""));
    }

    static Path fixture(String name) {
        Path p = Path.of("corpus", "fixtures", name);
        if (!Files.isRegularFile(p))
            throw new IllegalStateException("fixture missing (run tests from the project root): " + p);
        return p;
    }

    static Path copyFixture(String name, Path dir) throws IOException {
        Path target = dir.resolve(name);
        Files.copy(fixture(name), target, StandardCopyOption.REPLACE_EXISTING);
        return target;
    }

    /**
     * Builds a one-class jar whose {@code <clinit>} sets a system property.
     * Used to prove whether input-jar code was executed.
     */
    static Path markerJar(Path dir, String className, String property, String value) throws IOException {
        ClassWriter cw = new ClassWriter(0);
        cw.visit(V17, ACC_PUBLIC, className, null, "java/lang/Object", null);
        MethodVisitor mv = cw.visitMethod(ACC_STATIC, "<clinit>", "()V", null, null);
        mv.visitCode();
        mv.visitLdcInsn(property);
        mv.visitLdcInsn(value);
        mv.visitMethodInsn(INVOKESTATIC, "java/lang/System", "setProperty",
                "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;", false);
        mv.visitInsn(POP);
        mv.visitInsn(RETURN);
        mv.visitMaxs(2, 0);
        mv.visitEnd();
        cw.visitEnd();
        Path jar = dir.resolve("marker.jar");
        ClassIO.writeJar(jar.toString(), Map.of(className + ".class", cw.toByteArray()));
        return jar;
    }

    /**
     * Builds a one-class jar whose {@code main} sleeps in a loop forever.
     * Used to exercise the --run timeout path.
     */
    static Path sleeperJar(Path dir, String className) throws IOException {
        ClassWriter cw = new ClassWriter(0);
        cw.visit(V17, ACC_PUBLIC, className, null, "java/lang/Object", null);
        MethodVisitor mv = cw.visitMethod(ACC_PUBLIC | ACC_STATIC, "main",
                "([Ljava/lang/String;)V", null, null);
        mv.visitCode();
        Label loop = new Label();
        mv.visitLabel(loop);
        mv.visitLdcInsn(60_000L);
        mv.visitMethodInsn(INVOKESTATIC, "java/lang/Thread", "sleep", "(J)V", false);
        mv.visitJumpInsn(GOTO, loop);
        mv.visitMaxs(2, 1);
        mv.visitEnd();
        cw.visitEnd();
        Path jar = dir.resolve("sleeper.jar");
        ClassIO.writeJar(jar.toString(), Map.of(className + ".class", cw.toByteArray()));
        return jar;
    }

    /** Builds a jar from raw entry name -> content pairs (no validation). */
    static Path rawJar(Path dir, String fileName, Map<String, byte[]> entries) throws IOException {
        Path jar = dir.resolve(fileName);
        try (java.util.jar.JarOutputStream out =
                     new java.util.jar.JarOutputStream(Files.newOutputStream(jar))) {
            for (Map.Entry<String, byte[]> e : entries.entrySet()) {
                out.putNextEntry(new java.util.jar.JarEntry(e.getKey()));
                out.write(e.getValue());
                out.closeEntry();
            }
        }
        return jar;
    }

    /** A minimal but valid class file for {@code name} with no methods. */
    static byte[] emptyClass(String name) {
        ClassWriter cw = new ClassWriter(0);
        cw.visit(V17, ACC_PUBLIC, name, null, "java/lang/Object", null);
        cw.visitEnd();
        return cw.toByteArray();
    }
}
