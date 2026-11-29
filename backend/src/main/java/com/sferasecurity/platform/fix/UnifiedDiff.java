package com.sferasecurity.platform.fix;

/**
 * Minimal unified-diff writer for the edits {@link ManifestPatcher} makes (in-place rewrites
 * and inserted blocks). Common prefix/suffix lines are trimmed and the changed middle is emitted
 * as one hunk with context; the output applies with {@code git apply}.
 */
public final class UnifiedDiff {

    private static final int CONTEXT = 3;

    private UnifiedDiff() {
    }

    public static String of(String path, String before, String after) {
        String[] a = lines(before);
        String[] b = lines(after);
        int prefix = 0;
        while (prefix < a.length && prefix < b.length && a[prefix].equals(b[prefix])) {
            prefix++;
        }
        if (prefix == a.length && prefix == b.length) {
            return "";
        }
        int suffix = 0;
        while (suffix < a.length - prefix && suffix < b.length - prefix
                && a[a.length - 1 - suffix].equals(b[b.length - 1 - suffix])) {
            suffix++;
        }
        int from = Math.max(0, prefix - CONTEXT);
        int tail = Math.min(suffix, CONTEXT);
        int aEnd = a.length - suffix;
        int bEnd = b.length - suffix;
        int aLen = aEnd - from + tail;
        int bLen = bEnd - from + tail;

        StringBuilder out = new StringBuilder()
                .append("diff --git a/").append(path).append(" b/").append(path).append('\n')
                .append("--- a/").append(path).append('\n')
                .append("+++ b/").append(path).append('\n')
                .append("@@ -").append(range(from, aLen)).append(" +").append(range(from, bLen)).append(" @@\n");
        for (int i = from; i < prefix; i++) {
            out.append(' ').append(a[i]).append('\n');
        }
        for (int i = prefix; i < aEnd; i++) {
            out.append('-').append(a[i]).append('\n');
        }
        for (int i = prefix; i < bEnd; i++) {
            out.append('+').append(b[i]).append('\n');
        }
        for (int i = aEnd; i < aEnd + tail; i++) {
            out.append(' ').append(a[i]).append('\n');
        }
        return out.toString();
    }

    private static String range(int from, int len) {
        return len == 0 ? from + ",0" : (from + 1) + "," + len;
    }

    /** Lines without terminators; a trailing newline does not produce an extra empty line. */
    private static String[] lines(String s) {
        if (s.isEmpty()) {
            return new String[0];
        }
        String body = s.endsWith("\n") ? s.substring(0, s.length() - 1) : s;
        return body.split("\n", -1);
    }
}
