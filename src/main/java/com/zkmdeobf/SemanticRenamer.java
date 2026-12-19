package com.zkmdeobf;

import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.*;

import java.util.*;

/**
 * Recovers readable method names when no changelog names them, by reading how
 * the code itself uses each member.
 *
 * <ul>
 *   <li><b>String dispatch</b> — a {@code "extract".equals(command)} arm whose
 *       branch invokes exactly one suspicious static method names that method
 *       after the string, so a CLI dispatcher becomes
 *       {@code case "extract" -> extract(..)}.</li>
 *   <li><b>Class verb</b> — the single suspicious static method of a class
 *       named after an agent noun ({@code JnicExtractor}, {@code JnicPacker})
 *       takes the verb ({@code extract}, {@code pack}).</li>
 *   <li><b>Usage printer</b> — a void suspicious method that prints a
 *       {@code Usage:} string becomes {@code usage}.</li>
 * </ul>
 *
 * Only members {@link Renamer#suspicious(String) suspicious} enough to be
 * renamed anyway are touched, and entries are merged with
 * {@code putIfAbsent} semantics, so a changelog that provides a real name
 * always wins and the generated {@code m_00N} fallbacks stay only where no
 * evidence exists.
 */
final class SemanticRenamer {

    private SemanticRenamer() {}

    /** Agent suffix -> the verb the class performs. */
    private static final Map<String, String> AGENT_VERB = Map.ofEntries(
            Map.entry("Extractor", "extract"), Map.entry("Packer", "pack"),
            Map.entry("Loader", "load"), Map.entry("Reader", "read"),
            Map.entry("Writer", "write"), Map.entry("Decoder", "decode"),
            Map.entry("Encoder", "encode"), Map.entry("Handler", "handle"),
            Map.entry("Builder", "build"), Map.entry("Parser", "parse"),
            Map.entry("Scanner", "scan"), Map.entry("Verifier", "verify"));

    /**
     * Keys are {@code owner.name + desc} in the current (obfuscated) space.
     * {@code pending} is the mapping built so far (changelog classes and
     * fields), consulted for a class's future name — the verb heuristic reads
     * the agent suffix off the name the class is about to receive.
     */
    static Map<String, String> infer(Map<String, ClassNode> classes,
                                     Map<String, String> pending) {
        Map<String, String> out = new LinkedHashMap<>();
        for (ClassNode cn : classes.values()) {
            stringDispatch(cn, out);
            classVerb(cn, pending, out);
            usagePrinter(cn, out);
        }
        return out;
    }

    /** Pairs dispatch strings with the single suspicious callee of each arm. */
    private static void stringDispatch(ClassNode cn, Map<String, String> out) {
        for (MethodNode m : cn.methods) {
            if (m.instructions == null || m.instructions.size() == 0) continue;
            List<String> strings = new ArrayList<>();
            Map<String, Integer> callCount = new LinkedHashMap<>();
            List<String> targetOrder = new ArrayList<>();
            Map<String, String> targetKey = new HashMap<>();
            for (AbstractInsnNode n = m.instructions.getFirst(); n != null;
                    n = n.getNext()) {
                if (n instanceof LdcInsnNode l && l.cst instanceof String s
                        && isIdentifier(s)) {
                    AbstractInsnNode nx = n.getNext();
                    while (nx instanceof LineNumberNode || nx instanceof FrameNode)
                        nx = nx.getNext();
                    if (nx instanceof MethodInsnNode mi
                            && mi.getOpcode() == Opcodes.INVOKEVIRTUAL
                            && mi.owner.equals("java/lang/String")
                            && mi.name.equals("equals")
                            && !strings.contains(s))
                        strings.add(s);
                }
                if (n instanceof MethodInsnNode mi
                        && mi.getOpcode() == Opcodes.INVOKESTATIC
                        && mi.owner.equals(cn.name)
                        && Renamer.suspicious(mi.name)) {
                    String key = mi.name + mi.desc;
                    callCount.merge(key, 1, Integer::sum);
                    if (!targetKey.containsKey(key)) {
                        targetKey.put(key, mi.name);
                        targetOrder.add(key);
                    }
                }
            }
            // keep only callees invoked from exactly one site
            List<String> solo = new ArrayList<>();
            for (String k : targetOrder)
                if (callCount.get(k) == 1) solo.add(k);
            if (strings.isEmpty() || strings.size() != solo.size()) continue;
            for (int i = 0; i < strings.size(); i++) {
                String key = solo.get(i);
                String key2 = cn.name + "." + key;
                if (freeName(cn, strings.get(i)))
                    out.putIfAbsent(key2, strings.get(i));
            }
        }
    }

    /** Names the lone suspicious static method of an agent-noun class. */
    private static void classVerb(ClassNode cn, Map<String, String> pending,
                                  Map<String, String> out) {
        String future = pending.getOrDefault(cn.name, cn.name);
        String simple = future.contains("/")
                ? future.substring(future.lastIndexOf('/') + 1) : future;
        String verb = null;
        for (Map.Entry<String, String> e : AGENT_VERB.entrySet())
            if (simple.endsWith(e.getKey())) { verb = e.getValue(); break; }
        if (verb == null) return;
        // the future class may already receive this name for another member
        for (Map.Entry<String, String> e : pending.entrySet())
            if (e.getKey().startsWith(cn.name + ".") && e.getValue().equals(verb))
                return;
        MethodNode solo = null;
        int count = 0;
        for (MethodNode m : cn.methods) {
            if (m.name.startsWith("<")) continue;
            if ((m.access & Opcodes.ACC_STATIC) == 0) continue;
            if (!Renamer.suspicious(m.name)) continue;
            // string decryptors are removed later in the pipeline and carry
            // no domain meaning; do not let one block the verb inference
            if (m.desc.equals("(III)Ljava/lang/String;")
                    || m.desc.equals("(II)Ljava/lang/String;")) continue;
            solo = m;
            count++;
        }
        if (count != 1 || !freeName(cn, verb)) return;
        out.putIfAbsent(cn.name + "." + solo.name + solo.desc, verb);
    }

    /** A void suspicious method printing the usage text becomes {@code usage}. */
    private static void usagePrinter(ClassNode cn, Map<String, String> out) {
        for (MethodNode m : cn.methods) {
            if (!Type.getReturnType(m.desc).getDescriptor().equals("V")) continue;
            if ((m.access & Opcodes.ACC_STATIC) == 0) continue;
            if (!Renamer.suspicious(m.name)) continue;
            boolean printsUsage = false;
            for (AbstractInsnNode n = m.instructions.getFirst(); n != null;
                    n = n.getNext())
                if (n instanceof LdcInsnNode l && l.cst instanceof String s
                        && s.startsWith("Usage:")) { printsUsage = true; break; }
            if (!printsUsage || !freeName(cn, "usage")) continue;
            out.putIfAbsent(cn.name + "." + m.name + m.desc, "usage");
        }
    }

    /** The new name must be unused in the class, so nothing is shadowed. */
    private static boolean freeName(ClassNode cn, String name) {
        for (MethodNode m : cn.methods)
            if (m.name.equals(name)) return false;
        for (FieldNode f : cn.fields)
            if (f.name.equals(name)) return false;
        return true;
    }

    private static boolean isIdentifier(String s) {
        if (s.isEmpty() || !Character.isJavaIdentifierStart(s.charAt(0))) return false;
        for (int i = 1; i < s.length(); i++)
            if (!Character.isJavaIdentifierPart(s.charAt(i))) return false;
        return true;
    }
}
