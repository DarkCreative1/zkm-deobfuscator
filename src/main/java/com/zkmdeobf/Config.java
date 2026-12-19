package com.zkmdeobf;

import java.nio.file.Path;

/**
 * Immutable, typed configuration for one deobfuscation run.
 *
 * <p>This replaces the old pattern of reading {@code zkmdeobf.*} system
 * properties from deep inside the pipeline. System properties are still
 * honored by the deprecated {@link Pipeline#deobfuscateJar(String)} entry
 * point for backward compatibility, but new code should build a {@code Config}
 * explicitly and pass it to {@link Pipeline#deobfuscateJar(String, Config)}.
 *
 * <p>{@link #dynamicRecovery()} loads and executes code from the input jar
 * (class initializers and static helper methods run on the host JVM). It is
 * <b>disabled by default</b> and must be opted into explicitly. It is not a
 * sandbox and provides no isolation: only enable it for jars you authored or
 * fully trust.
 */
public record Config(
        /** Heuristic name generation. Names from an explicit changelog always apply. */
        boolean rename,
        /** Execute code from the input jar. Default: false (static analysis only). */
        boolean dynamicRecovery,
        /** ZKM changelog used to restore exact original names, or null. */
        Path changelog,
        /** Print extra diagnostics when a class fails to re-encode. */
        boolean debugWrite) {

    /** Static analysis, heuristic renaming on, no changelog. */
    public static Config defaults() {
        return new Config(true, false, null, false);
    }

    /**
     * Legacy configuration read from {@code zkmdeobf.*} system properties.
     * Unlike the historical behavior, an unset {@code zkmdeobf.dyn} now means
     * dynamic recovery is <b>off</b>; it must be set to {@code "true"}
     * explicitly.
     */
    public static Config fromSystemProperties() {
        boolean rename = !"false".equals(System.getProperty("zkmdeobf.rename", "true"));
        boolean dyn = "true".equals(System.getProperty("zkmdeobf.dyn", "false"));
        String map = System.getProperty("zkmdeobf.changelog");
        Path changelog = (map == null || map.isBlank()) ? null : Path.of(map);
        boolean debug = Boolean.getBoolean("zkmdeobf.debugWrite");
        return new Config(rename, dyn, changelog, debug);
    }

    public Config withRename(boolean value) {
        return new Config(value, dynamicRecovery, changelog, debugWrite);
    }

    public Config withDynamicRecovery(boolean value) {
        return new Config(rename, value, changelog, debugWrite);
    }

    public Config withChangelog(Path value) {
        return new Config(rename, dynamicRecovery, value, debugWrite);
    }

    public Config withDebugWrite(boolean value) {
        return new Config(rename, dynamicRecovery, changelog, value);
    }
}
