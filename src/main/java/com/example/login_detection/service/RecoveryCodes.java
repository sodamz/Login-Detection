package com.example.login_detection.service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;

/** One-time backup codes, shared by the authenticator app and passkeys. Only hashes are stored. */
final class RecoveryCodes {
    static final int COUNT = 8;
    private static final String ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789";

    private RecoveryCodes() {
    }

    /** Eight codes like "abcde-fgh23", about 49 bits each. */
    static List<String> generate(SecureRandom random) {
        var codes = new ArrayList<String>(COUNT);
        for (int index = 0; index < COUNT; index++) {
            var code = new StringBuilder(11);
            for (int position = 0; position < 10; position++) {
                if (position == 5) code.append('-');
                code.append(ALPHABET.charAt(random.nextInt(ALPHABET.length())));
            }
            codes.add(code.toString());
        }
        return List.copyOf(codes);
    }

    /** Accepts codes typed with any case, spaces or a missing hyphen; returns null for anything else. */
    static String normalize(String code) {
        if (code == null) {
            return null;
        }
        String compact = code.toLowerCase(Locale.ROOT).replace("-", "").replace(" ", "").trim();
        if (!compact.matches("[" + ALPHABET + "]{10}")) {
            return null;
        }
        return compact.substring(0, 5) + "-" + compact.substring(5);
    }

    static String hash(Long accountId, String normalizedCode) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest((accountId + ":" + normalizedCode).getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException("SHA-256 is required", impossible);
        }
    }
}
