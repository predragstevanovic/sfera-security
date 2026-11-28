package com.sferasecurity.platform.scan;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.UUID;

public final class Fingerprints {

    private Fingerprints() {
    }

    /** SHA256(component_id + scanner_type + rule_id_or_cve + file_path + package_name). */
    public static String of(UUID componentId, RawFinding f) {
        String material = String.join("|",
                componentId.toString(),
                f.scanner().name(),
                f.ruleId(),
                nz(f.filePath()),
                nz(f.packageName()));
        try {
            MessageDigest sha = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(sha.digest(material.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String nz(String s) {
        return s == null ? "" : s;
    }
}
