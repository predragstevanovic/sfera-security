package com.sferasecurity.platform.fix;

import java.util.ArrayList;
import java.util.List;

/**
 * Minimal unified-diff writer for in-place line edits (the only kind {@link ManifestPatcher}
 * produces). The output applies with {@code git apply} / {@code patch -p1}.
 */
public final class UnifiedDiff {

    private static final int CONTEXT = 3;

    private UnifiedDiff() {
    }

    public static String of(String path, String before, String after) {
        String[] a = before.split("\n", -1);
        String[] b = after.split("\n", -1);
        if (a.length != b.length) {
            throw new IllegalArgumentException("Only in-place line edits are supported");
        }
        List<Integer> changed = new ArrayList<>();
        for (int i = 0; i < a.length; i++) {
            if (!a[i].equals(b[i])) {
                changed.add(i);
            }
        }
        if (changed.isEmpty()) {
            return "";
        }
        StringBuilder out = new StringBuilder()
                .append("diff --git a/").append(path).append(" b/").append(path).append('\n')
                .append("--- a/").append(path).append('\n')
                .append("+++ b/").append(path).append('\n');
        int idx = 0;
        while (idx < changed.size()) {
            int from = Math.max(0, changed.get(idx) - CONTEXT);
            int last = changed.get(idx);
            while (idx + 1 < changed.size() && changed.get(idx + 1) - last <= CONTEXT * 2) {
                last = changed.get(++idx);
            }
            int to = Math.min(a.length - 1, last + CONTEXT);
            if (to == a.length - 1 && a[to].isEmpty()) {
                to--; // trailing newline is not a line of its own
            }
            int len = to - from + 1;
            out.append("@@ -").append(from + 1).append(',').append(len)
                    .append(" +").append(from + 1).append(',').append(len).append(" @@\n");
            for (int i = from; i <= to; i++) {
                if (a[i].equals(b[i])) {
                    out.append(' ').append(a[i]).append('\n');
                } else {
                    out.append('-').append(a[i]).append('\n');
                    out.append('+').append(b[i]).append('\n');
                }
            }
            idx++;
        }
        return out.toString();
    }
}
