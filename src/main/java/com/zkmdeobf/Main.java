package com.zkmdeobf;

import org.objectweb.asm.tree.ClassNode;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.TreeMap;

/**
 * CLI entry point. Responsibilities: argument parsing, help text, exit codes,
 * output writing and the optional {@code --run} child JVM. All analysis is
 * delegated to {@link Pipeline}; configuration is a typed {@link Config}.
 *
 * <p>Exit codes: 0 success, 1 processing/verification/run failure, 2 bad
 * command line.
 *
 * <p>Security defaults: analysis is purely static unless {@code --dyn} is
 * passed explicitly. Output is written atomically only after verification
 * succeeds, and the input file is never overwritten.
 */
public final class Main {
    private Main() {}

    private static final String VERSION = version();

    static final long DEFAULT_RUN_TIMEOUT_SECONDS = 120;
    /** Cap on console output captured from the --run child JVM. */
    static final long RUN_OUTPUT_CAP_BYTES = 1L << 20;
    /** Heap limit passed to the --run child JVM. */
    static final int RUN_MAX_HEAP_MB = 512;

    private static String version() {
        String v = Main.class.getPackage().getImplementationVersion();
        if (v != null && !v.isBlank()) return v;
        v = Main.class.getPackage().getSpecificationVersion();
        if (v != null && !v.isBlank()) return v;
        return "dev";
    }

    public static void main(String[] args) {
        int code;
        try {
            code = run(args);
        } catch (Throwable t) {
            System.err.println("error: unexpected failure: " + t);
            code = 1;
        }
        if (code != 0) System.exit(code);
    }

    /** Parsed command line. */
    private record Cli(
            String input, Path output, String runMain, long runTimeoutSeconds,
            boolean rename, boolean dyn, Path changelog, Path jsonReport,
            boolean help, boolean version) {}

    private static final class UsageError extends Exception {
        private static final long serialVersionUID = 1L;
        UsageError(String message) { super(message); }
    }

    static int run(String[] args) {
        Cli cli;
        try {
            cli = parse(args);
        } catch (UsageError e) {
            System.err.println("error: " + e.getMessage());
            System.err.println("Run with --help for usage.");
            return 2;
        }
        if (cli.help()) {
            usage();
            return 0;
        }
        if (cli.version()) {
            System.out.println("zkm-deobfuscator " + VERSION);
            return 0;
        }
        if (cli.input() == null) {
            usage();
            return 0;
        }
        Report rep = new Report(cli);
        int code = execute(cli, rep);
        if (cli.jsonReport() != null) {
            try {
                JsonReport.write(cli.jsonReport(), rep.render(code));
            } catch (Exception e) {
                System.err.println("error: cannot write JSON report: " + e.getMessage());
                if (code == 0) code = 1;
            }
        }
        return code;
    }

    private static Cli parse(String[] args) throws UsageError {
        String input = null;
        Path output = null, changelog = null, jsonReport = null;
        String runMain = null;
        long runTimeout = DEFAULT_RUN_TIMEOUT_SECONDS;
        boolean rename = true, dyn = false;
        for (int i = 0; i < args.length; i++) {
            String a = args[i];
            boolean hasValue = i + 1 < args.length;
            switch (a) {
                case "-h", "--help" -> {
                    return new Cli(null, null, null, 0, true, false, null, null, true, false);
                }
                case "-V", "--version" -> {
                    return new Cli(null, null, null, 0, true, false, null, null, false, true);
                }
                case "-o", "--output" -> {
                    if (!hasValue) throw new UsageError(a + " needs a file path");
                    output = Path.of(args[++i]);
                }
                case "--map" -> {
                    if (!hasValue) throw new UsageError(a + " needs a file path");
                    changelog = Path.of(args[++i]);
                }
                case "--json" -> {
                    if (!hasValue) throw new UsageError(a + " needs a file path");
                    jsonReport = Path.of(args[++i]);
                }
                case "--run" -> {
                    if (!hasValue) throw new UsageError(a + " needs a main class name");
                    runMain = args[++i];
                }
                case "--run-timeout" -> {
                    if (!hasValue) throw new UsageError(a + " needs a number of seconds");
                    String v = args[++i];
                    try {
                        runTimeout = Long.parseLong(v);
                    } catch (NumberFormatException e) {
                        throw new UsageError(a + " needs a number of seconds, got '" + v + "'");
                    }
                    if (runTimeout <= 0) throw new UsageError(a + " must be positive");
                }
                case "--rename" -> rename = true;
                case "--no-rename" -> rename = false;
                case "--dyn" -> dyn = true;
                case "--no-dyn" -> dyn = false;
                default -> {
                    if (a.startsWith("-")) throw new UsageError(a + " is not a known option");
                    if (input == null) input = a;
                    else throw new UsageError(a + " is an unexpected extra argument");
                }
            }
        }
        if (runMain != null && output == null)
            throw new UsageError("--run needs --output, there is no jar to run from");
        return new Cli(input, output, runMain, runTimeout, rename, dyn,
                changelog, jsonReport, false, false);
    }

    private static int execute(Cli cli, Report rep) {
        Path inputPath = Path.of(cli.input());
        if (!Files.isRegularFile(inputPath)) {
            System.err.println("error: input jar not found: " + cli.input());
            rep.error = "input jar not found: " + cli.input();
            return 1;
        }
        if (cli.output() != null && sameFile(inputPath, cli.output())) {
            System.err.println("error: input and output are the same file: " + cli.input()
                    + " (refusing to overwrite the input)");
            rep.error = "input and output are the same file";
            return 2;
        }
        if (cli.dyn()) {
            System.err.println("WARNING: --dyn loads and executes code from the input jar on this"
                    + " machine (class initializers and static methods run on the host JVM).");
            System.err.println("WARNING: this is not a sandbox. Only use --dyn on jars you"
                    + " authored or fully trust.");
        }
        Config config = new Config(cli.rename(), cli.dyn(), cli.changelog(), false);
        rep.dynamicRecovery = cli.dyn();

        Pipeline.Result r;
        try {
            r = Pipeline.deobfuscateJar(cli.input(), config);
        } catch (Exception e) {
            System.err.println("FAILED: " + e);
            rep.error = String.valueOf(e);
            return 1;
        }
        Pipeline.Stats s = r.stats();
        rep.stats = s;
        rep.verified = r.verified();
        rep.verifyLog = r.verifyLog();

        System.out.println("class: " + s.classes());
        System.out.println("  str_patched=" + s.strPatched() + " int_patched=" + s.intPatched()
                + " handlers_removed=" + s.handlersRemoved() + " flow_folded=" + s.flowFolded()
                + " dead_removed=" + s.deadRemoved() + " ref_inlined=" + s.refInlined()
                + " param_calls=" + s.paramCalls() + " param_callees=" + s.paramCallees()
                + " renamed=" + s.renamed());
        if (s.saltedGroups() > 0) System.out.println("  salted_groups=" + s.saltedGroups());
        if (!s.strSkipped().isEmpty()) System.out.println("  str_skipped=" + s.strSkipped().size());
        if (!s.intUnresolved().isEmpty()) System.out.println("  int_unresolved=" + s.intUnresolved().size());

        if (cli.output() == null) {
            System.out.println("verify: " + (r.verified() ? "OK" : "FAIL") + " " + r.verifyLog());
            if (!r.verified()) {
                rep.error = "verification failed: " + r.verifyLog();
                return 1;
            }
        } else {
            // Verify first, write second: a failed verification must never
            // leave a misleading output file on disk.
            if (!r.verified()) {
                System.out.println("verify: FAIL " + r.verifyLog());
                System.err.println("error: verification failed; no output written to "
                        + cli.output());
                rep.error = "verification failed: " + r.verifyLog();
                return 1;
            }
            Map<String, byte[]> sorted = new TreeMap<>(r.jar());
            try {
                ClassIO.writeJarAtomic(cli.output(), sorted);
            } catch (Exception e) {
                System.err.println("error: cannot write output jar: " + e.getMessage());
                rep.error = "cannot write output jar: " + e.getMessage();
                return 1;
            }
            System.out.println("output: " + cli.output());
            System.out.println("verify: OK " + r.verifyLog());
            try {
                Map<String, ClassNode> check = ClassIO.readJar(cli.output().toString());
                System.out.println("classes: " + check.size() + " read");
            } catch (Exception e) {
                System.err.println("error: written jar does not re-read cleanly: " + e.getMessage());
                rep.error = "written jar does not re-read cleanly: " + e.getMessage();
                return 1;
            }
        }

        if (cli.runMain() != null) {
            ProcessRunner.Result rr;
            try {
                rr = ProcessRunner.run(cli.output(), cli.runMain(), cli.runTimeoutSeconds(),
                        RUN_OUTPUT_CAP_BYTES, RUN_MAX_HEAP_MB);
            } catch (Exception e) {
                System.err.println("run FAILED: " + e.getMessage());
                rep.error = "run failed: " + e.getMessage();
                return 1;
            }
            rep.runMain = cli.runMain();
            rep.runFinished = rr.finished();
            rep.runExitCode = rr.exitCode();
            rep.runOutputHead = rr.outputHead();
            if (!rr.finished()) {
                System.out.println("run FAILED: timeout after " + cli.runTimeoutSeconds() + "s");
                rep.error = "run timed out after " + cli.runTimeoutSeconds() + "s";
                return 1;
            }
            boolean ok = rr.ok();
            System.out.println("run: " + (ok ? "OK" : "FAIL") + " " + rr.outputHead());
            if (rr.outputTruncated())
                System.out.println("run: console output truncated at " + RUN_OUTPUT_CAP_BYTES + " bytes");
            if (!ok) {
                System.out.println("run: child exit code " + rr.exitCode());
                rep.error = "run exited with code " + rr.exitCode();
                return 1;
            }
        }
        return 0;
    }

    /** True when both paths exist and denote the same file, or are equal after normalization. */
    private static boolean sameFile(Path input, Path output) {
        try {
            if (Files.exists(output) && Files.isSameFile(input, output)) return true;
        } catch (Exception ignored) {
            // fall through to the normalized-path comparison
        }
        return input.toAbsolutePath().normalize().equals(output.toAbsolutePath().normalize());
    }

    /** Accumulates the data for the optional JSON report. */
    private static final class Report {
        private final Cli cli;
        Pipeline.Stats stats;
        boolean verified;
        String verifyLog = "";
        boolean dynamicRecovery;
        String runMain;
        boolean runFinished;
        Integer runExitCode;
        String runOutputHead = "";
        String error;

        Report(Cli cli) { this.cli = cli; }

        String render(int exitCode) {
            JsonReport.Obj root = new JsonReport.Obj()
                    .field("tool", "zkm-deobfuscator")
                    .field("version", VERSION)
                    .field("input", cli.input())
                    .field("output", cli.output() == null ? null : cli.output().toString())
                    .field("dynamicRecovery", dynamicRecovery)
                    .field("ok", exitCode == 0)
                    .field("exitCode", exitCode)
                    .field("verified", verified)
                    .field("verifyLog", verifyLog)
                    .field("error", error);
            if (stats != null) root.field("stats", JsonReport.stats(stats));
            if (runMain != null) {
                root.field("run", new JsonReport.Obj()
                        .field("main", runMain)
                        .field("finished", runFinished)
                        .field("exitCode", runExitCode == null ? -1 : runExitCode)
                        .field("outputHead", runOutputHead));
            }
            return root.render();
        }
    }

    private static void usage() {
        String nl = System.lineSeparator();
        System.out.print(
            "zkm-deobfuscator " + VERSION + " - static deobfuscator for Zelix KlassMaster jars" + nl
            + nl
            + "USAGE" + nl
            + "  java -jar zkm-deobfuscator.jar <input.jar> [options]" + nl
            + nl
            + "OPTIONS" + nl
            + "  -o, --output <file>   Write the deobfuscated jar to this path." + nl
            + "                        Without it the jar is analysed but not written." + nl
            + "                        The file is written atomically and only after" + nl
            + "                        verification succeeds; the input file is never" + nl
            + "                        overwritten." + nl
            + "      --map <file>      ZKM changelog used to restore the exact original" + nl
            + "                        member names. Without it names are heuristics." + nl
            + "      --rename          Enable heuristic name generation. This is the default." + nl
            + "      --no-rename       Disable heuristic name generation. Names supplied" + nl
            + "                        through --map still apply." + nl
            + "      --dyn             Enable dynamic recovery: load the input jar and" + nl
            + "                        execute its class initializers and static helpers" + nl
            + "                        on this machine to recover values static analysis" + nl
            + "                        cannot. OFF by default. Not a sandbox: only use on" + nl
            + "                        jars you authored or fully trust." + nl
            + "      --no-dyn         Explicitly disable dynamic recovery (the default)." + nl
            + "      --run <main>      Run a class from the produced jar after writing" + nl
            + "                        it, and report whether it exited cleanly." + nl
            + "                        Requires --output. The child JVM gets a bounded" + nl
            + "                        heap and a wall-clock timeout." + nl
            + "      --run-timeout <s> Timeout in seconds for --run (default "
            + DEFAULT_RUN_TIMEOUT_SECONDS + ")." + nl
            + "      --json <file>     Write a machine-readable JSON report of the run" + nl
            + "                        (counters, verification result, run outcome)." + nl
            + "  -h, --help            Show this help and exit." + nl
            + "  -V, --version         Show the version and exit." + nl
            + nl
            + "EXAMPLES" + nl
            + "  Deobfuscate and write the result (static analysis only):" + nl
            + "    java -jar zkm-deobfuscator.jar input.jar -o output.jar" + nl
            + nl
            + "  Restore exact original names using the ZKM changelog:" + nl
            + "    java -jar zkm-deobfuscator.jar input.jar -o output.jar \\" + nl
            + "        --map changelog.txt" + nl
            + nl
            + "  Deobfuscate, then run the entry point to confirm it works:" + nl
            + "    java -jar zkm-deobfuscator.jar input.jar -o output.jar \\" + nl
            + "        --map changelog.txt --run com.example.Main" + nl
            + nl
            + "SECURITY" + nl
            + "  Analysis is static by default: no code from the input jar is loaded" + nl
            + "  or executed. --dyn and --run execute jar code on the host JVM without" + nl
            + "  sandboxing; use them only on jars you authored or fully trust, and" + nl
            + "  only for authorized analysis. See SECURITY.md." + nl
            + nl
            + "REPORTING" + nl
            + "  After each run the tool prints what it changed. Every counter counts" + nl
            + "  sites that were repaired. Nothing is guessed:" + nl
            + nl
            + "    str_patched      encrypted string literals restored" + nl
            + "    salted_groups    ZKM seed values recovered for salted string" + nl
            + "                     decryptors (printed only when non-zero)" + nl
            + "    str_skipped      sites left untouched because the pattern was not" + nl
            + "                     recognised. Non-zero means the jar is not fully" + nl
            + "                     clean." + nl
            + "    int_patched      recovered integer constants" + nl
            + "    int_unresolved   integer sites that stayed opaque. ZKM threads" + nl
            + "                     its key through the call graph; the pipeline" + nl
            + "                     follows it, and only sites whose seed comes" + nl
            + "                     from outside the jar stay here." + nl
            + "    handlers_removed fake exception handlers and their try blocks" + nl
            + "    flow_folded      opaque predicates and constant branches folded" + nl
            + "    dead_removed     dead stores and unreachable code" + nl
            + "    ref_inlined      ZKM reference indirection call sites resolved" + nl
            + "    param_calls      obfuscated call arguments unpacked at the caller" + nl
            + "    param_callees    obfuscated parameters unpacked in the callee" + nl
            + "    renamed          members renamed" + nl
            + nl
            + "  A verify line follows. OK means every class in the output parses, its" + nl
            + "  stack frames recompute cleanly and every in-jar reference resolves." + nl
            + nl
            + "EXIT STATUS" + nl
            + "  0  the run completed and verification passed. Read str_skipped and" + nl
            + "     int_unresolved to judge how much was left unresolved" + nl
            + "  1  processing failed, verification failed, the output could not be" + nl
            + "     written, or --run failed/timed out" + nl
            + "  2  bad command line" + nl
            + nl
            + "REQUIREMENTS" + nl
            + "  Java 17 or newer. ASM is bundled in this jar." + nl
            + nl
            + "ZKM only targets Zelix KlassMaster protected jars. Other obfuscators are" + nl
            + "out of scope. Not affiliated with Zelix KlassMaster." + nl
        );
    }
}
