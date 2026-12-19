package com.zkmdeobf;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.List;
import java.util.Map;

/**
 * Minimal dependency-free JSON writer for the optional {@code --json} report.
 * Only the subset needed for the report is implemented: objects, arrays,
 * strings, numbers, booleans and null, built with a small fluent builder.
 */
final class JsonReport {

    private JsonReport() {}

    /** A JSON object under construction. */
    static final class Obj {
        private final StringBuilder sb = new StringBuilder("{");
        private boolean first = true;

        Obj field(String name, String value) {
            sep(name);
            sb.append(value == null ? "null" : quote(value));
            return this;
        }

        Obj field(String name, long value) {
            sep(name);
            sb.append(value);
            return this;
        }

        Obj field(String name, boolean value) {
            sep(name);
            sb.append(value);
            return this;
        }

        Obj field(String name, Obj value) {
            sep(name);
            sb.append(value == null ? "null" : value.render());
            return this;
        }

        Obj field(String name, List<String> values) {
            sep(name);
            if (values == null) {
                sb.append("null");
            } else {
                sb.append('[');
                for (int i = 0; i < values.size(); i++) {
                    if (i > 0) sb.append(',');
                    sb.append(quote(values.get(i)));
                }
                sb.append(']');
            }
            return this;
        }

        private void sep(String name) {
            if (!first) sb.append(',');
            first = false;
            sb.append(quote(name)).append(':');
        }

        String render() {
            return sb.append('}').toString();
        }
    }

    static String quote(String s) {
        StringBuilder o = new StringBuilder(s.length() + 2).append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> o.append("\\\"");
                case '\\' -> o.append("\\\\");
                case '\n' -> o.append("\\n");
                case '\r' -> o.append("\\r");
                case '\t' -> o.append("\\t");
                default -> {
                    if (c < 0x20) o.append(String.format("\\u%04x", (int) c));
                    else o.append(c);
                }
            }
        }
        return o.append('"').toString();
    }

    /** Writes the report atomically: temp file in the same directory, then move. */
    static void write(Path target, String json) throws IOException {
        Path abs = target.toAbsolutePath();
        Path dir = abs.getParent();
        if (dir != null) Files.createDirectories(dir);
        Path tmp = Files.createTempFile(dir, abs.getFileName().toString(), ".tmp");
        boolean moved = false;
        try {
            Files.writeString(tmp, json, StandardCharsets.UTF_8);
            try {
                Files.move(tmp, abs, StandardCopyOption.ATOMIC_MOVE,
                        StandardCopyOption.REPLACE_EXISTING);
            } catch (java.nio.file.AtomicMoveNotSupportedException e) {
                Files.move(tmp, abs, StandardCopyOption.REPLACE_EXISTING);
            }
            moved = true;
        } finally {
            if (!moved) Files.deleteIfExists(tmp);
        }
    }

    /** Builds the stats object shared by the text and JSON reports. */
    static Obj stats(Pipeline.Stats s) {
        return new Obj()
                .field("classes", s.classes())
                .field("str_patched", s.strPatched())
                .field("str_skipped", s.strSkipped())
                .field("salted_groups", s.saltedGroups())
                .field("int_patched", s.intPatched())
                .field("int_unresolved", s.intUnresolved())
                .field("handlers_removed", s.handlersRemoved())
                .field("flow_folded", s.flowFolded())
                .field("dead_removed", s.deadRemoved())
                .field("ref_inlined", s.refInlined())
                .field("param_calls", s.paramCalls())
                .field("param_callees", s.paramCallees())
                .field("renamed", s.renamed());
    }

    /** Sorted entry names of a jar map, for reports that list output content. */
    static List<String> sortedNames(Map<String, byte[]> jar) {
        return jar.keySet().stream().sorted().toList();
    }
}
