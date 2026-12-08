package com.example.login_detection.service;

import com.example.login_detection.repository.UserRepository;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Set;

/**
 * Recognises a failed password that is the account's real password with one of the most common typos:
 * caps lock left on, the first letter's case flipped, or one extra character at the end.
 *
 * Such failures are recorded as typos, so they do not make a later login on a trusted device ask for a second
 * factor. The submitted password is only compared with the stored hash and never stored. The check never lets
 * the failed attempt itself succeed.
 */
@Component
public class PasswordTypoChecker {
    static final int CORRECTIONS = 3;
    // bcrypt only reads the first 72 bytes; longer inputs are not checked.
    private static final int MAX_BYTES = 72;
    // Compared when the account does not exist, so the response time does not reveal registered emails.
    private final String dummyHash;

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;

    public PasswordTypoChecker(UserRepository userRepository, PasswordEncoder passwordEncoder) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.dummyHash = passwordEncoder.encode(java.util.UUID.randomUUID().toString());
    }

    public boolean isNearMissTypo(String email, String submitted) {
        if (email == null || submitted == null || submitted.isEmpty()
                || submitted.getBytes(java.nio.charset.StandardCharsets.UTF_8).length > MAX_BYTES + 1) {
            return false;
        }
        String hash = userRepository.findByEmail(email.trim().toLowerCase(Locale.ROOT))
                .map(user -> user.getPassword())
                .orElse(null);
        boolean matched = false;
        // Always run the same number of comparisons, whether or not the account exists.
        for (String candidate : padded(corrections(submitted))) {
            try {
                boolean ok = passwordEncoder.matches(candidate, hash == null ? dummyHash : hash);
                matched |= ok && hash != null;
            } catch (IllegalArgumentException tooLong) {
                // A candidate bcrypt refuses cannot be the stored password.
            }
        }
        return matched;
    }

    /** The corrected candidates, without the submitted value itself. */
    static Set<String> corrections(String submitted) {
        var candidates = new LinkedHashSet<String>();
        candidates.add(swapCase(submitted));
        int first = submitted.codePointAt(0);
        int flipped = Character.isUpperCase(first) ? Character.toLowerCase(first) : Character.toUpperCase(first);
        candidates.add(new StringBuilder().appendCodePoint(flipped)
                .append(submitted.substring(Character.charCount(first))).toString());
        if (submitted.codePointCount(0, submitted.length()) > 1) {
            candidates.add(submitted.substring(0, submitted.offsetByCodePoints(submitted.length(), -1)));
        }
        candidates.remove(submitted);
        return candidates;
    }

    private static String[] padded(Set<String> candidates) {
        var list = new java.util.ArrayList<>(candidates);
        while (list.size() < CORRECTIONS) {
            list.add("\u0000");
        }
        return list.toArray(String[]::new);
    }

    private static String swapCase(String value) {
        var swapped = new StringBuilder(value.length());
        value.codePoints().forEach(c -> swapped.appendCodePoint(
                Character.isUpperCase(c) ? Character.toLowerCase(c)
                        : Character.isLowerCase(c) ? Character.toUpperCase(c) : c));
        return swapped.toString();
    }
}
