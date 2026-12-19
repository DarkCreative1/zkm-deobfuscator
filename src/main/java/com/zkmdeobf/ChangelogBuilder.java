package com.zkmdeobf;

import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.*;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.regex.*;

/**
 * Builds a ZKM-style changelog from a jar that already carries the original
 * names, by matching its classes to the obfuscated jar structurally.
 *
 * <p>The obfuscator only renames identifiers; descriptors, access flags and the
 * class hierarchy survive, so two classes that are the same class have the same
 * member descriptor set. That is enough to pair them without a changelog.</p>
 *
 * <p>When a reference changelog is supplied (4th arg), its {@code Class:}
 * lines provide the obfuscated→original class map directly, skipping the
 * similarity matcher. This is essential when the similarity matcher would
 * mis-assign classes that happen to have similar structure but different
 * hierarchy positions.</p>
 *
 * <p>Method pairing uses two passes:
 * <ol>
 *   <li>Positional descriptor pairing: the n-th method of a given descriptor
 *       in the obf class is the n-th of that descriptor in the source class.</li>
 *   <li>Subsequence fallback: for methods whose descriptors differ because ZKM
 *       inserted extra {@code long}/{@code int} key parameters, the source's
 *       argument types are matched as an order-preserving subsequence of the
 *       obf method's argument types, requiring the same return type and that
 *       all extra args are primitive. Unique matches only.</li>
 * </ol>
 * </p>
 */
public final class ChangelogBuilder {
    private ChangelogBuilder() {}

    public static void main(String[] args) throws Exception {
        Map<String, ClassNode> obf = ClassIO.readJar(args[0]);
        Map<String, ClassNode> named = ClassIO.readJar(args[1]);
        Path out = Paths.get(args[2]);

        Map<String, String> clsMap;
        if (args.length >= 4) {
            clsMap = parseClassMap(Paths.get(args[3]));
            System.err.println("using class map from " + args[3]
                    + ": " + clsMap.size() + " classes");
            for (Map.Entry<String, String> e : clsMap.entrySet())
                System.err.println("  " + e.getKey() + "  ->  " + e.getValue());
        } else {
            clsMap = matchClasses(obf, named);
        }
        // The reference jar's descriptors use the original class names; the
        // obfuscated jar's use the short ones. Translate one side so the
        // member pairing can compare like with like.
        Map<String, String> origToObf = new HashMap<>();
        for (Map.Entry<String, String> e : clsMap.entrySet()) origToObf.put(e.getValue(), e.getKey());
        java.util.function.UnaryOperator<String> tr =
                d -> translate(d, origToObf);
        System.err.println("matched " + clsMap.size() + "/" + obf.size() + " classes");
        if (args.length < 4) {
            for (Map.Entry<String, String> e : clsMap.entrySet())
                System.err.println("  " + e.getKey() + "  ->  " + e.getValue());
        }

        StringBuilder sb = new StringBuilder();
        sb.append("// generated from a jar that already carries the original names\n");
        for (Map.Entry<String, ClassNode> e : obf.entrySet()) {
            ClassNode o = e.getValue();
            String orig = clsMap.get(o.name);
            if (orig == null) continue;
            ClassNode n = named.get(orig + ".class");
            if (n == null) continue;
            sb.append("\nClass: ").append(access(o.access)).append(' ')
              .append(dotted(orig)).append("\t=>\t").append(o.name).append('\n');
            sb.append("\tFieldsOf: ").append(dotted(orig)).append('\n');
            Map<String, List<FieldNode>> oF = byDescFields(o);
            for (FieldNode f : n.fields) {
                f = withDesc(f, tr.apply(f.desc));
                // The reference jar may itself have been through a tool that
                // generated f_000_I style names; those are not originals.
                if (generated(f.name)) { next(oF, f.desc); continue; }
                FieldNode match = next(oF, f.desc);
                if (match == null) continue;
                if (match.name.equals(f.name)) continue;
                sb.append("\t\t").append(access(f.access)).append(' ')
                  .append(Type.getType(f.desc).getClassName()).append(' ').append(f.name)
                  .append("\t=>\t").append(match.name).append('\n');
            }
            sb.append("\tMethodsOf: ").append(dotted(orig)).append('\n');
            Map<String, List<MethodNode>> oM = byDescMethods(o);
            // --- Pre-pass: match by name within same descriptor bucket ---
            // ZKM preserves names of methods that override external interfaces
            // (e.g., Closeable.close()). Without this pre-pass, the positional
            // pairing would consume such a name-preserved obf method for a
            // different source method (e.g., releaseResources() → close()),
            // leaving the real close() stranded.
            Set<String> nameMatchedKeys = new HashSet<>();
            for (MethodNode m : n.methods) {
                if (m.name.startsWith("<")) continue;
                if (generated(m.name)) continue;
                String md = tr.apply(m.desc);
                List<MethodNode> bucket = oM.get(md);
                if (bucket == null) continue;
                for (Iterator<MethodNode> it = bucket.iterator(); it.hasNext(); ) {
                    if (it.next().name.equals(m.name)) {
                        it.remove();
                        nameMatchedKeys.add(m.name + md);
                        break;
                    }
                }
            }
            // --- Pass 1: positional descriptor pairing ---
            List<MethodNode> unmatchedSrc = new ArrayList<>();
            for (MethodNode m : n.methods) {
                if (m.name.startsWith("<")) continue;
                String md = tr.apply(m.desc);
                if (generated(m.name)) { next(oM, md); continue; }
                if (nameMatchedKeys.contains(m.name + md)) continue;
                MethodNode match = next(oM, md);
                if (match == null) {
                    unmatchedSrc.add(m);
                    continue;
                }
                if (match.name.equals(m.name)) continue;
                appendMethodMapping(sb, m, match, md);
            }
            // --- Pass 2: subsequence fallback for ZKM key-padded methods ---
            // ZKM inserts extra long/int key parameters; the source method's
            // argument types survive as an order-preserving subsequence of the
            // obf method's argument types, with the same return type and all
            // extra args being primitive.
            List<MethodNode> remainingObf = new ArrayList<>();
            for (List<MethodNode> bucket : oM.values()) remainingObf.addAll(bucket);
            Set<MethodNode> subConsumed = new HashSet<>();
            for (MethodNode m : unmatchedSrc) {
                if (generated(m.name)) continue;
                String md = tr.apply(m.desc);
                Type srcRet = Type.getReturnType(md);
                Type[] srcArgs = Type.getArgumentTypes(md);
                MethodNode best = null;
                for (MethodNode cand : remainingObf) {
                    if (subConsumed.contains(cand)) continue;
                    if (!Type.getReturnType(cand.desc).equals(srcRet)) continue;
                    Type[] candArgs = Type.getArgumentTypes(cand.desc);
                    if (!isSubsequence(srcArgs, candArgs)) continue;
                    if (!extraArgsPrimitive(srcArgs, candArgs)) continue;
                    if (best != null) { best = null; break; } // ambiguous
                    best = cand;
                }
                if (best != null && !best.name.equals(m.name)) {
                    subConsumed.add(best);
                    appendMethodMapping(sb, m, best, md);
                }
            }
        }
        Files.writeString(out, sb.toString(), StandardCharsets.UTF_8);
        System.err.println("wrote " + out);
    }

    /**
     * Parses {@code Class:} lines from a ZKM changelog to build an
     * obfuscated→original class map. Both sides are converted to internal
     * names (slashes).
     */
    private static Map<String, String> parseClassMap(Path changelog) throws IOException {
        Map<String, String> clsMap = new LinkedHashMap<>();
        Pattern classLine =
                Pattern.compile("^Class:\\s+.*?([\\w.$]+)\\s+=>\\s+([\\w.$/]+)\\s*$");
        for (String line : Files.readAllLines(changelog, StandardCharsets.UTF_8)) {
            String t = line.trim();
            Matcher m = classLine.matcher(t);
            if (m.matches()) {
                String orig = m.group(1).replace('.', '/');
                String obf  = m.group(2).replace('.', '/');
                clsMap.put(obf, orig);
            }
        }
        return clsMap;
    }

    /**
     * Pairs the two jars' classes by rename-invariant similarity: the member
     * descriptor multisets, the class flags and the in-jar hierarchy shape.
     * ZKM only renames identifiers, so the same class keeps its structure.
     */
    private static Map<String, String> matchClasses(Map<String, ClassNode> obf,
                                                   Map<String, ClassNode> named) {
        List<String> obfNames = new ArrayList<>(obf.keySet());
        List<String> namedNames = new ArrayList<>(named.keySet());
        Map<String, double[]> ov = new HashMap<>();
        Map<String, double[]> nv = new HashMap<>();
        for (String k : obfNames) ov.put(k, features(obf.get(k)));
        for (String k : namedNames) nv.put(k, features(named.get(k)));

        // score[obf][named]
        double[][] score = new double[obfNames.size()][namedNames.size()];
        for (int i = 0; i < obfNames.size(); i++)
            for (int j = 0; j < namedNames.size(); j++)
                score[i][j] = similarity(ov.get(obfNames.get(i)), nv.get(namedNames.get(j)));

        // mutual best match, highest score first
        List<int[]> pairs = new ArrayList<>();
        for (int i = 0; i < obfNames.size(); i++)
            for (int j = 0; j < namedNames.size(); j++)
                pairs.add(new int[]{i, j});
        pairs.sort((a, b) -> Double.compare(score[b[0]][b[1]], score[a[0]][a[1]]));
        Set<Integer> usedO = new HashSet<>(), usedN = new HashSet<>();
        Map<String, String> map = new LinkedHashMap<>();
        StringBuilder report = new StringBuilder();
        for (int[] p : pairs) {
            if (usedO.contains(p[0]) || usedN.contains(p[1])) continue;
            double sc = score[p[0]][p[1]];
            if (sc < 0.55) continue;
            usedO.add(p[0]);
            usedN.add(p[1]);
            String o = obfNames.get(p[0]).replace(".class", "");
            String n = namedNames.get(p[1]).replace(".class", "");
            map.put(o, n);
            report.append(String.format("  %.3f  %s -> %s%n", sc, o, n));
        }
        System.err.print(report);
        return map;
    }

    private static double[] features(ClassNode cn) {
        List<String> md = new ArrayList<>();
        for (MethodNode m : cn.methods)
            if (!m.name.startsWith("<")) md.add(m.desc);
        List<String> fd = new ArrayList<>();
        for (FieldNode f : cn.fields) fd.add(f.desc);
        return new double[]{
                md.size(), fd.size(),
                (cn.access & Opcodes.ACC_ABSTRACT) != 0 ? 1 : 0,
                (cn.access & Opcodes.ACC_INTERFACE) != 0 ? 1 : 0,
                hash(md), hash(fd),
                // The superclass of a class that does not inherit from inside the
                // jar is a rename-invariant name.
                cn.superName == null ? 0 : cn.superName.hashCode(),
                cn.interfaces == null || cn.interfaces.isEmpty() ? 0
                        : cn.interfaces.get(0).hashCode()
        };
    }

    private static double hash(List<String> l) {
        List<String> s = new ArrayList<>(l);
        Collections.sort(s);
        long h = 1125899906842597L;
        for (String x : s) { h = h * 31 + x.hashCode(); h ^= (h >>> 29); }
        return h;
    }

    private static double similarity(double[] a, double[] b) {
        double sc = 0;
        if (a[2] == b[2]) sc += 0.15;
        if (a[3] == b[3]) sc += 0.15;
        if (a[0] > 0 && a[0] == b[0]) sc += 0.2;
        if (a[1] > 0 && a[1] == b[1]) sc += 0.2;
        if (a[4] == b[4]) sc += 0.25;
        if (a[5] == b[5]) sc += 0.2;
        if (a[6] == b[6]) sc += 0.2;
        if (a[7] == b[7]) sc += 0.1;
        return sc;
    }

    /**
     * A class fingerprint: the declaration order of members, each method's code
     * size, and the set of string constants. ZKM only renames identifiers, so
     * two versions of the same class keep all three.
     */
    private static String signature(ClassNode cn) {
        StringBuilder ms = new StringBuilder();
        for (MethodNode m : cn.methods) {
            if (m.name.startsWith("<")) continue;
            int ops = 0;
            for (AbstractInsnNode n = m.instructions.getFirst(); n != null; n = n.getNext())
                if (n.getOpcode() >= 0) ops++;
            ms.append(m.desc).append('/').append(ops).append(',');
        }
        StringBuilder fs = new StringBuilder();
        for (FieldNode f : cn.fields) fs.append(f.desc).append(',');
        List<String> strs = new ArrayList<>();
        for (MethodNode m : cn.methods)
            for (AbstractInsnNode n = m.instructions.getFirst(); n != null; n = n.getNext())
                if (n instanceof LdcInsnNode l && l.cst instanceof String s2) strs.add(s2);
        Collections.sort(strs);
        return ((cn.access & Opcodes.ACC_INTERFACE) != 0 ? "I" : "C")
                + ((cn.access & Opcodes.ACC_ABSTRACT) != 0 ? "A" : "")
                + "|" + ms + "|" + fs + "|" + strs;
    }

    /**
     * Pairs members by descriptor <em>and</em> declaration order. ZKM keeps the
     * declaration order, so the n-th field of a given type in the obfuscated
     * class is the n-th field of that type in the reference class.
     */
    private static Map<String, List<FieldNode>> byDescFields(ClassNode cn) {
        Map<String, List<FieldNode>> o = new LinkedHashMap<>();
        for (FieldNode f : cn.fields) o.computeIfAbsent(f.desc, k -> new ArrayList<>()).add(f);
        return o;
    }

    private static Map<String, List<MethodNode>> byDescMethods(ClassNode cn) {
        Map<String, List<MethodNode>> o = new LinkedHashMap<>();
        for (MethodNode m : cn.methods) {
            if (m.name.startsWith("<")) continue;
            o.computeIfAbsent(m.desc, k -> new ArrayList<>()).add(m);
        }
        return o;
    }

    /** Names of the shape {@code f_012_I} / {@code m_007} are tool-generated. */
    private static boolean generated(String n) {
        if (n.length() < 3 || n.charAt(1) != '_') return false;
        int i = 2;
        while (i < n.length() && Character.isDigit(n.charAt(i))) i++;
        return i > 2 && (i == n.length() || n.charAt(i) == '_');
    }

    /** Rewrites obfuscated class references in a descriptor to the originals. */
    private static String translate(String desc, Map<String, String> clsMap) {
        if (desc.indexOf('L') < 0 || clsMap.isEmpty()) return desc;
        StringBuilder sb = new StringBuilder(desc.length() + 16);
        int i = 0;
        while (i < desc.length()) {
            char c = desc.charAt(i);
            if (c != 'L') { sb.append(c); i++; continue; }
            int end = desc.indexOf(';', i);
            if (end < 0) { sb.append(desc, i, desc.length()); break; }
            String obf = desc.substring(i + 1, end);
            String orig = clsMap.get(obf);
            sb.append('L').append(orig != null ? orig : obf).append(';');
            i = end + 1;
        }
        return sb.toString();
    }

    private static FieldNode withDesc(FieldNode f, String desc) {
        return new FieldNode(f.access, f.name, desc, (String) null, null);
    }

    /** Consumes the next member of {@code desc} from an ordered bucket. */
    private static <T> T next(Map<String, List<T>> byDesc, String desc) {
        List<T> l = byDesc.get(desc);
        if (l == null || l.isEmpty()) return null;
        return l.remove(0);
    }

    // ─── Subsequence helpers ───────────────────────────────────────────

    /**
     * Returns {@code true} if {@code sub} is an order-preserving subsequence
     * of {@code full}, using greedy matching.
     */
    private static boolean isSubsequence(Type[] sub, Type[] full) {
        int j = 0;
        for (Type t : full)
            if (j < sub.length && sub[j].equals(t)) j++;
        return j == sub.length;
    }

    /**
     * Returns {@code true} if every element of {@code full} that is not part
     * of the greedy subsequence match of {@code sub} is a primitive type.
     * ZKM's key-padding inserts only {@code long} and {@code int} parameters;
     * requiring all extras to be primitive prevents false matches where an
     * unrelated reference type happens to be skipped.
     */
    private static boolean extraArgsPrimitive(Type[] sub, Type[] full) {
        int j = 0;
        for (Type t : full) {
            if (j < sub.length && sub[j].equals(t)) {
                j++;
            } else {
                if (!isPrimitive(t)) return false;
            }
        }
        return true;
    }

    private static boolean isPrimitive(Type t) {
        int s = t.getSort();
        return s == Type.INT || s == Type.LONG || s == Type.BOOLEAN
            || s == Type.BYTE || s == Type.SHORT || s == Type.CHAR
            || s == Type.FLOAT || s == Type.DOUBLE;
    }

    // ─── Output helpers ────────────────────────────────────────────────

    /**
     * Appends a method mapping line to the changelog StringBuilder. The LEFT
     * side carries the source method's name and translated params; the RIGHT
     * side carries the obf method's name and actual params. A trailing {@code *}
     * marks a descriptor mismatch (the ChangeLogMap parser strips it).
     */
    private static void appendMethodMapping(StringBuilder sb, MethodNode src,
            MethodNode obf, String translatedDesc) {
        Type ret = Type.getReturnType(translatedDesc);
        StringBuilder ps = new StringBuilder();
        for (Type t : Type.getArgumentTypes(translatedDesc)) {
            if (ps.length() > 0) ps.append(", ");
            ps.append(t.getClassName());
        }
        StringBuilder ops = new StringBuilder();
        for (Type t : Type.getArgumentTypes(obf.desc)) {
            if (ops.length() > 0) ops.append(", ");
            ops.append(t.getClassName());
        }
        sb.append("\t\t").append(access(src.access)).append(' ')
          .append(ret.getClassName()).append(' ').append(src.name)
          .append('(').append(ps).append(')')
          .append("\t=>\t").append(obf.name)
          .append('(').append(ops).append(')')
          .append(src.desc.equals(obf.desc) ? "" : "*")
          .append('\n');
    }

    private static String access(int a) {
        StringBuilder b = new StringBuilder();
        if ((a & Opcodes.ACC_PUBLIC) != 0) b.append("public ");
        else if ((a & Opcodes.ACC_PRIVATE) != 0) b.append("private ");
        else if ((a & Opcodes.ACC_PROTECTED) != 0) b.append("protected ");
        if ((a & Opcodes.ACC_STATIC) != 0) b.append("static ");
        if ((a & Opcodes.ACC_FINAL) != 0) b.append("final ");
        if ((a & Opcodes.ACC_ABSTRACT) != 0) b.append("abstract ");
        return b.toString().trim();
    }

    private static String dotted(String internal) {
        return internal.replace('/', '.');
    }
}
