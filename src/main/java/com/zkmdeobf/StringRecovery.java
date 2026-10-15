package com.zkmdeobf;

import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.*;

import java.lang.reflect.Field;
import java.util.*;

/**
 * Recovers string literals protected by Zelix KlassMaster's salted
 * {@code (III)Ljava/lang/String;} decryptor.
 *
 * <p>ZKM 27 can encrypt a class's string literals into a {@code String[]} table
 * and expose a decryptor shaped like</p>
 *
 * <pre>
 *   private static String a(int arg0, int arg1, int arg2) {
 *       int idx = (arg0 ^ arg2 ^ C) &amp; M;
 *       if (cache[idx] != null) return cache[idx];
 *       char[] c = table[idx].toCharArray();
 *       int sh = shuffle[c[0] &amp; 255];
 *       int key = arg1 ^ arg2;
 *       int lo = (key &amp; 255) - sh;  if (lo &lt; 0) lo += 256;
 *       int hi = ((key &gt;&gt;&gt; 8) &amp; 255) - sh;  if (hi &lt; 0) hi += 256;
 *       for (int i = 0; i &lt; c.length; i++) { ... rolling xor ... }
 *       return cache[idx] = new String(c).intern();
 *   }
 * </pre>
 *
 * <p>The third argument is not a constant at the call site: ZKM threads a
 * per-method seed through the code and each site pushes a slice of it, so the
 * usual "read the two instructions before the call" matcher sees nothing and
 * every literal in such a jar stays encrypted.</p>
 *
 * <p>The index only depends on {@code arg0 ^ arg2} masked by {@code M}, and the
 * table length bounds the index. That turns the unknown seed into a set of at
 * most {@code table.length} candidates per site. Candidates are scored on the
 * whole group of sites that share one seed local, and a group is only rewritten
 * when exactly one candidate decrypts every site in it to printable text. A
 * wrong guess would corrupt the class, so ambiguity means "leave it alone and
 * report it", never "pick the best looking one".</p>
 */
public final class StringRecovery {
    private StringRecovery() {}

    /**
     * Upper bound on the string table for the candidate-seed search. The search
     * is exponential-ish in the number of candidates, and a large table means
     * the decryptor is not the shape this path understands.
     */
    private static final int MAX_SEARCH_TABLE = 1024;

    /** Minimum average printable-ASCII ratio accepted for a group. */
    private static final double MIN_SCORE = 0.90;

    public record Site(String method, int arg0, int arg1, int saltLocal,
                       AbstractInsnNode from, AbstractInsnNode invoke) {}

    static final class Decryptor {
        MethodNode method;
        int indexXor;
        int mask = 0xFFFF;
        int[] shuffle;
    }

    public record Result(int patched, int groups, int unresolved, List<String> notes) {}

    public static Result recover(ClassNode cn, ClassLoader dyn) {
        return recover(cn, dyn, null);
    }

    /**
     * @param methodSeeds local values that are only known from the callers,
     *                    keyed by {@code methodName + methodDesc}, or
     *                    {@code null}. When the salt local is known the seed
     *                    search is skipped entirely. See {@link SeedResolver}.
     */
    public static Result recover(ClassNode cn, ClassLoader dyn,
                                 Map<String, Map<Integer, Object>> methodSeeds) {
        List<String> notes = new ArrayList<>();
        Map<String, MethodNode> decryptors = new LinkedHashMap<>();
        for (MethodNode m : cn.methods) {
            // Only the salted (III) variant is handled here. The unsalted (II)
            // and (IJ) shapes are already covered by the lookup-recovery passes.
            if (m.desc.equals("(III)Ljava/lang/String;")) decryptors.put(m.name + m.desc, m);
        }
        if (decryptors.isEmpty()) return new Result(0, 0, 0, notes);

        // Which decryptors are actually called from inside this class?
        Map<String, List<Site>> perDecryptor = new LinkedHashMap<>();
        for (MethodNode m : cn.methods) {
            Map<Integer, Object> mSeed = methodSeeds == null ? null : methodSeeds.get(m.name + m.desc);
            for (AbstractInsnNode n = m.instructions.getFirst(); n != null; n = n.getNext()) {
                if (!(n instanceof MethodInsnNode mi) || n.getOpcode() != Opcodes.INVOKESTATIC) continue;
                if (!mi.owner.equals(cn.name)) continue;
                MethodNode dm = decryptors.get(mi.name + mi.desc);
                if (dm == null) continue;
                ConstEval.Args ev = ConstEval.eval(m, mi, mSeed);
                if (ev == null) continue;
                Object[] v = ev.values();
                if (!(v[0] instanceof Integer a0) || !(v[1] instanceof Integer a1)) continue;
                // A constant salt needs no search; encode it in the group key as
                // -(salt + 2) so it can never collide with a real local slot.
                int saltLocal = v[2] instanceof Integer known ? -2 - known : ev.loads()[2];
                perDecryptor.computeIfAbsent(mi.name + mi.desc, k -> new ArrayList<>())
                        .add(new Site(m.name + m.desc, a0, a1, saltLocal, ev.start(), n));
            }
        }
        if (perDecryptor.isEmpty()) return new Result(0, 0, 0, notes);

        int patched = 0, groups = 0, unresolved = 0;
        List<String> table = null;
        // The whole class is resolved before anything is rewritten, so a
        // contradiction found late still prevents every earlier patch.
        List<Object[]> planned = new ArrayList<>();   // {methodKey, Site, plain, salt, decryptor}
        for (Map.Entry<String, List<Site>> e : perDecryptor.entrySet()) {
            MethodNode dm = decryptors.get(e.getKey());
            Decryptor d = parse(dm);
            if (d == null) {
                unresolved += e.getValue().size();
                notes.add(cn.name + "::" + dm.name + dm.desc + " desifre-formulu-taninmadi");
                continue;
            }
            if (table == null) table = table(cn, dyn);
            if (table == null || table.isEmpty()) {
                unresolved += e.getValue().size();
                notes.add(cn.name + "::" + dm.name + dm.desc + " string-tablosu-yok");
                continue;
            }

            // Group by (method, salt local): one unknown seed per method, and
            // the same slot index in a different method is a different seed.
            Map<String, List<Site>> bySalt = new LinkedHashMap<>();
            for (Site s : e.getValue()) {
                bySalt.computeIfAbsent(s.method() + "|L" + s.saltLocal(), k -> new ArrayList<>()).add(s);
            }
            for (Map.Entry<String, List<Site>> g : bySalt.entrySet()) {
                List<Site> sites = g.getValue();
                int local = sites.get(0).saltLocal();
                int salt;
                if (local <= -2) {
                    salt = -2 - local;
                } else {
                    if (table.size() > MAX_SEARCH_TABLE) {
                        unresolved += sites.size();
                        notes.add(cn.name + "::" + dm.name + dm.desc + " L" + local
                                + " tablo-cozulemez (" + table.size() + " kayit)");
                        continue;
                    }
                    int[] found = solveSalt(sites, d, table);
                    if (found == null) {
                        unresolved += sites.size();
                        notes.add(cn.name + "::" + dm.name + dm.desc + " L" + local
                                + " salt-cozulemedi (" + sites.size() + " site)");
                        continue;
                    }
                    salt = found[0];
                    groups++;
                }
                for (Site s : sites) {
                    String pl = decrypt(table, d, s.arg0(), s.arg1(), salt);
                    if (pl == null) { unresolved++; continue; }
                    planned.add(new Object[]{s.method(), s, pl, salt, d});
                }
            }
        }

        // One table entry cannot be two different original strings. If two
        // sites resolve the same index to different text then at least one seed
        // is wrong, and with it every value derived from that seed, so nothing
        // is written at all.
        Map<Integer, String> byIdx = new HashMap<>();
        List<String> bad = new ArrayList<>();
        for (Object[] p : planned) {
            Site s = (Site) p[1];
            Decryptor d = (Decryptor) p[4];
            int idx = (s.arg0() ^ ((Integer) p[3]) ^ d.indexXor) & d.mask;
            String prev = byIdx.putIfAbsent(idx, (String) p[2]);
            if (prev != null && !prev.equals(p[2])) {
                bad.add(cn.name + " idx" + idx + ": [" + prev + "] vs [" + p[2] + "]");
                break;
            }
        }
        if (bad.isEmpty()) {
            for (Object[] p : planned) {
                MethodNode host = findMethod(cn, (String) p[0]);
                if (host == null) { unresolved++; continue; }
                if (Rewriter.patchCallSite(host, ((Site) p[1]).from(),
                        ((Site) p[1]).invoke(), (String) p[2])) {
                    patched++;
                } else unresolved++;
            }
        } else {
            unresolved += planned.size();
            notes.addAll(bad);
        }
        return new Result(patched, groups, unresolved, notes);
    }

    /**
     * Finds the salt shared by every site in {@code sites}.
     *
     * @return a one-element array with the salt, or {@code null} when the
     *         evidence is ambiguous
     */
    private static int[] solveSalt(List<Site> sites, Decryptor d, List<String> table) {
        int n = table.size();
        Site probe = sites.get(0);
        double best = -1, second = -1;
        int bestSalt = 0;
        for (int i = 0; i < n; i++) {
            int base = (probe.arg0() ^ d.indexXor ^ i) & d.mask;
            for (int extra : extras(d.mask)) {
                int salt = (base | extra) & 0xFFFF;
                double sc = score(sites, d, table, salt);
                if (sc < 0) continue;
                if (sc > best) {
                    second = best;
                    best = sc;
                    bestSalt = salt;
                } else if (sc > second) {
                    second = sc;
                }
            }
        }
        if (best < MIN_SCORE) return null;
        // A tie means two different seeds decrypt this group to something that
        // looks like text. Refuse to choose.
        if (second >= best - 1e-9) return null;
        return new int[]{bestSalt};
    }

    private static int[] extras(int mask) {
        int free = (~mask) & 0xFFFF;
        return free == 0 ? new int[]{0} : new int[]{0, free};
    }

    /** Average printable ratio for a candidate salt, or -1 when it is invalid. */
    private static double score(List<Site> sites, Decryptor d, List<String> table, int salt) {
        double sum = 0;
        for (Site s : sites) {
            String pl = decrypt(table, d, s.arg0(), s.arg1(), salt);
            if (pl == null) return -1;
            sum += Crypto.scoreAscii(pl);
        }
        return sum / sites.size();
    }

    private static String decrypt(List<String> table, Decryptor d, int arg0, int arg1, int salt) {
        int idx = (arg0 ^ salt ^ d.indexXor) & d.mask;
        if (idx < 0 || idx >= table.size()) return null;
        String enc = table.get(idx);
        if (enc == null || enc.isEmpty()) return null;
        try {
            String pl = LookupRecovery.innerDecrypt(enc, arg1 ^ salt, d.shuffle);
            return pl.isEmpty() ? null : pl;
        } catch (RuntimeException ex) {
            return null;
        }
    }

    private static MethodNode findMethod(ClassNode cn, String key) {
        for (MethodNode m : cn.methods) {
            if ((m.name + m.desc).equals(key)) return m;
        }
        return null;
    }

    // ---------------------------------------------------------------- parsing

    static Decryptor parse(MethodNode m) {
        Decryptor d = new Decryptor();
        d.method = m;
        d.shuffle = shuffle(m);
        int[] formula = indexFormula(m);
        if (formula == null) return null;
        d.indexXor = formula[0];
        d.mask = formula[1];
        if (d.shuffle == null) return null;
        return d;
    }

    /**
     * Extracts {@code C} and {@code M} from {@code idx = (arg0 ^ arg2 ^ C) & M}
     * by locating the array read of the encrypted table and folding the
     * arithmetic that feeds its index.
     */
    static int[] indexFormula(MethodNode m) {
        List<AbstractInsnNode> real = realInsns(m);
        for (int k = 0; k + 2 < real.size(); k++) {
            if (!(real.get(k) instanceof FieldInsnNode f) || f.getOpcode() != Opcodes.GETSTATIC
                    || !f.desc.equals("[Ljava/lang/String;")) continue;
            if (real.get(k + 1).getOpcode() != Opcodes.ILOAD) continue;
            if (real.get(k + 2).getOpcode() != Opcodes.AALOAD) continue;
            int local = ((VarInsnNode) real.get(k + 1)).var;
            for (int j = k - 1; j >= 0; j--) {
                if (real.get(j) instanceof VarInsnNode v && v.getOpcode() == Opcodes.ISTORE
                        && v.var == local) {
                    int[] r = fold(real, j);
                    if (r != null) return r;
                }
            }
        }
        return null;
    }

    /** Walks the expression that ends at {@code storeIdx} collecting ^C and &M. */
    private static int[] fold(List<AbstractInsnNode> real, int storeIdx) {
        int xor = 0;
        Integer mask = null;
        for (int j = storeIdx - 1, steps = 0; j >= 0 && steps < 32; j--, steps++) {
            AbstractInsnNode x = real.get(j);
            int op = x.getOpcode();
            if (op == Opcodes.ISTORE || op == Opcodes.LSTORE || op == Opcodes.ASTORE
                    || op == Opcodes.PUTSTATIC || op == Opcodes.PUTFIELD) break;
            if (x instanceof JumpInsnNode || x instanceof LabelNode) break;
            if (op == Opcodes.IXOR) {
                Integer c = ClassIO.constInt(real.get(j - 1 < 0 ? j : j - 1));
                if (c != null) xor ^= c;
            } else if (op == Opcodes.IAND) {
                Integer c = ClassIO.constInt(real.get(j - 1 < 0 ? j : j - 1));
                if (c != null && mask == null) mask = c;
            }
        }
        if (mask == null) return null;
        return new int[]{xor, mask};
    }

    /** The 0..255 shuffle table ZKM reads with the first encrypted character. */
    static int[] shuffle(MethodNode m) {
        for (AbstractInsnNode n = m.instructions.getFirst(); n != null; n = n.getNext()) {
            if (!(n instanceof TableSwitchInsnNode t)) continue;
            long span = (long) t.max - (long) t.min + 1;
            if (span < 200 || span > 4096) continue;
            List<LabelNode> order = new ArrayList<>(t.labels);
            order.add(t.dflt);
            List<Integer> vals = new ArrayList<>();
            boolean ok = true;
            for (LabelNode lab : order) {
                AbstractInsnNode cur = lab.getNext();
                while (cur != null && (cur instanceof LabelNode || cur instanceof LineNumberNode
                        || cur instanceof FrameNode)) cur = cur.getNext();
                Integer v = cur == null ? null : ClassIO.constInt(cur);
                if (v == null || v < 0 || v > 255) { ok = false; break; }
                vals.add(v & 0xFF);
            }
            if (!ok || vals.size() < 256) continue;
            boolean[] seen = new boolean[256];
            boolean perm = true;
            for (int i = 0; i < 256; i++) {
                if (seen[vals.get(i)]) { perm = false; break; }
                seen[vals.get(i)] = true;
            }
            if (!perm) continue;
            int[] o = new int[256];
            for (int i = 0; i < 256; i++) o[i] = vals.get(i);
            return o;
        }
        return null;
    }

    private static List<AbstractInsnNode> realInsns(MethodNode m) {
        List<AbstractInsnNode> o = new ArrayList<>();
        for (AbstractInsnNode n = m.instructions.getFirst(); n != null; n = n.getNext()) {
            if (ConstEval.isPseudo(n) || n.getOpcode() == Opcodes.NOP) continue;
            o.add(n);
        }
        return o;
    }

    // ------------------------------------------------------------------ table

    /**
     * The encrypted {@code String[]} table. The runtime value is preferred
     * because it is exactly what the decryptor reads; the static path is a
     * fallback for {@code --no-dyn} runs.
     */
    static List<String> table(ClassNode cn, ClassLoader dyn) {
        if (dyn != null) {
            try {
                Class<?> c = Class.forName(cn.name.replace('/', '.'), true, dyn);
                for (Field f : c.getDeclaredFields()) {
                    if (f.getType() != String[].class) continue;
                    f.setAccessible(true);
                    String[] a = (String[]) f.get(null);
                    if (a != null && a.length > 0 && a[0] != null) return Arrays.asList(a);
                }
            } catch (Throwable ignored) {
                // fall through to the static extraction
            }
        }
        List<String> t = StringDecryptor.recoverFieldTable(cn);
        if (t != null && !t.isEmpty()) return t;
        TableExtractor.Tables te = TableExtractor.extract(cn);
        if (te != null && !te.strings().isEmpty()) return te.strings();
        return null;
    }
}
