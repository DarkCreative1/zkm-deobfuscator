package com.zkmdeobf;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.concurrent.TimeUnit;

/**
 * Runs a main class from a produced jar in a child JVM, with hard limits.
 *
 * <p>This executes the <i>output</i> jar, which the user explicitly requested
 * with {@code --run}. It is not a sandbox: the child gets a bounded heap
 * ({@code -Xmx}), a wall-clock timeout and a capture cap on its console
 * output, but no OS-level isolation. Only run jars you trust.
 */
final class ProcessRunner {

    private ProcessRunner() {}

    /** Outcome of one child JVM run. */
    record Result(
            /** False when the timeout fired and the child was killed. */
            boolean finished,
            /** Child exit code, or null when it never exited on its own. */
            Integer exitCode,
            /** First bytes of combined stdout/stderr, capped at the capture limit. */
            String outputHead,
            /** True when the child produced more output than the capture limit. */
            boolean outputTruncated) {

        boolean ok() {
            return finished && exitCode != null && exitCode == 0;
        }
    }

    /**
     * Runs {@code mainClass} from {@code jar}.
     *
     * @param timeoutSeconds wall-clock limit; the child is destroyed forcibly
     *                       when it is exceeded
     * @param maxOutputBytes cap on captured console output; the stream keeps
     *                       being drained (so the child never blocks on a full
     *                       pipe) but bytes beyond the cap are discarded
     * @param maxHeapMb      {@code -Xmx} for the child JVM
     */
    static Result run(Path jar, String mainClass, long timeoutSeconds,
                      long maxOutputBytes, int maxHeapMb) throws IOException, InterruptedException {
        String javaBin = Path.of(System.getProperty("java.home"), "bin", "java").toString();
        Process p = new ProcessBuilder(javaBin, "-Xmx" + maxHeapMb + "m",
                "-cp", jar.toString(), mainClass)
                .redirectErrorStream(true).start();
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        long[] total = {0};
        boolean[] truncated = {false};
        // Drain stdout on a side thread BEFORE waiting: otherwise a chatty
        // child (>pipe buffer) blocks forever while we block in waitFor -- a
        // classic subprocess deadlock.
        Thread drain = new Thread(() -> {
            try (InputStream in = p.getInputStream()) {
                byte[] chunk = new byte[8192];
                int r;
                while ((r = in.read(chunk)) >= 0) {
                    total[0] += r;
                    if (buf.size() < maxOutputBytes) {
                        int keep = (int) Math.min(r, maxOutputBytes - buf.size());
                        buf.write(chunk, 0, keep);
                        if (keep < r) truncated[0] = true;
                    } else {
                        truncated[0] = true;
                    }
                }
            } catch (Exception ignored) {
                // stream closed because the child died; nothing to drain
            }
        });
        drain.setDaemon(true);
        drain.start();
        try {
            boolean finished = p.waitFor(timeoutSeconds, TimeUnit.SECONDS);
            if (!finished) {
                p.destroyForcibly();
                p.waitFor(5, TimeUnit.SECONDS);
                drain.join(5000);
                return new Result(false, null, head(buf), truncated[0]);
            }
            drain.join(5000);
            return new Result(true, p.exitValue(), head(buf), truncated[0]);
        } finally {
            // Never leak the child process, whatever happens above.
            if (p.isAlive()) p.destroyForcibly();
        }
    }

    private static String head(ByteArrayOutputStream buf) {
        String out = buf.toString(StandardCharsets.UTF_8).replace("\r", "").strip();
        if (out.length() > 300) out = out.substring(0, 300) + "...";
        return out;
    }
}
