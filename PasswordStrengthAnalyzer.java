import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.List;
import java.util.Scanner;

/**
 * Password Strength Analyzer
 * ---------------------------
 * Checks a user-entered password for length, complexity, and uniqueness,
 * gives it a strength rating, suggests a stronger alternative, and
 * demonstrates a basic cryptography concept (SHA-256 hashing).
 */
public class PasswordStrengthAnalyzer {

    // A small list of very common / weak passwords for the uniqueness check.
    // In a real product this would be a much larger dictionary or an online
    // breach-database lookup (e.g. Have I Been Pwned's API).
    private static final List<String> COMMON_PASSWORDS = Arrays.asList(
            "password", "123456", "123456789", "qwerty", "abc123",
            "letmein", "welcome", "admin", "iloveyou", "password1"
    );

    public static void main(String[] args) {
        Scanner scanner = new Scanner(System.in);
        System.out.print("Enter a password to analyze: ");
        String password = scanner.nextLine();

        int score = 0;

        // ---- 1. Length check ----
        int lengthScore = checkLength(password);
        score += lengthScore;

        // ---- 2. Complexity check ----
        int complexityScore = checkComplexity(password);
        score += complexityScore;

        // ---- 3. Uniqueness check ----
        int uniquenessScore = checkUniqueness(password);
        score += uniquenessScore;

        // ---- Print detailed report ----
        System.out.println("\n===== Password Strength Report =====");
        System.out.println("Length: " + password.length() + " characters");
        printComplexityDetails(password);
        printUniquenessDetails(password);

        String rating = getStrengthLabel(score);
        System.out.println("\nOverall Score: " + score + " / 10");
        System.out.println("Strength Rating: " + rating);

        // ---- Suggestion ----
        if (!rating.equals("Very Strong")) {
            String suggestion = suggestStrongerPassword();
            System.out.println("\nSuggested stronger password: " + suggestion);
            System.out.println("(Generated using SecureRandom, a cryptographically strong random number generator.)");
        } else {
            System.out.println("\nGreat job! This password is already very strong.");
        }

        // ---- Bonus: cryptography concept — hashing ----
        String hash = sha256Hash(password);
        System.out.println("\n--- Cryptography Concept: Hashing ---");
        System.out.println("Real systems never store your password directly.");
        System.out.println("Instead they store a one-way hash of it, like this SHA-256 hash:");
        System.out.println(hash);

        scanner.close();
    }

    /**
     * Length scoring:
     * < 8 chars: 0 points (too short, insecure)
     * 8-11 chars: 1 point (minimum acceptable)
     * 12-15 chars: 2 points (good)
     * 16+ chars: 3 points (excellent)
     */
    private static int checkLength(String password) {
        int len = password.length();
        if (len < 8) return 0;
        if (len < 12) return 1;
        if (len < 16) return 2;
        return 3;
    }

    /**
     * Complexity scoring: +1 for each character category present
     * (uppercase, lowercase, digit, special character). Max 4 points.
     */
    private static int checkComplexity(String password) {
        int points = 0;
        if (password.chars().anyMatch(Character::isUpperCase)) points++;
        if (password.chars().anyMatch(Character::isLowerCase)) points++;
        if (password.chars().anyMatch(Character::isDigit)) points++;
        if (password.chars().anyMatch(c -> !Character.isLetterOrDigit(c))) points++;
        return points;
    }

    /**
     * Uniqueness scoring: checks for common passwords, sequential patterns
     * (e.g. "abcd", "1234"), and excessive repeated characters (e.g. "aaaa").
     * Starts at 3 points, deducts for red flags.
     */
    private static int checkUniqueness(String password) {
        int points = 3;
        String lower = password.toLowerCase();

        if (COMMON_PASSWORDS.contains(lower)) {
            points -= 3; // instantly very weak
        }
        if (hasSequentialChars(lower)) {
            points -= 1;
        }
        if (hasRepeatedChars(lower)) {
            points -= 1;
        }

        return Math.max(points, 0);
    }

    private static boolean hasSequentialChars(String s) {
        for (int i = 0; i < s.length() - 2; i++) {
            char a = s.charAt(i), b = s.charAt(i + 1), c = s.charAt(i + 2);
            if ((b == a + 1 && c == b + 1) || (b == a - 1 && c == b - 1)) {
                return true; // e.g. "abc", "cba", "123"
            }
        }
        return false;
    }

    private static boolean hasRepeatedChars(String s) {
        for (int i = 0; i < s.length() - 2; i++) {
            if (s.charAt(i) == s.charAt(i + 1) && s.charAt(i + 1) == s.charAt(i + 2)) {
                return true; // e.g. "aaa", "111"
            }
        }
        return false;
    }

    private static void printComplexityDetails(String password) {
        System.out.println("Contains uppercase letters: " + password.chars().anyMatch(Character::isUpperCase));
        System.out.println("Contains lowercase letters: " + password.chars().anyMatch(Character::isLowerCase));
        System.out.println("Contains digits: " + password.chars().anyMatch(Character::isDigit));
        System.out.println("Contains special characters: " + password.chars().anyMatch(c -> !Character.isLetterOrDigit(c)));
    }

    private static void printUniquenessDetails(String password) {
        String lower = password.toLowerCase();
        System.out.println("Is a common/weak password: " + COMMON_PASSWORDS.contains(lower));
        System.out.println("Has sequential characters (e.g. abc, 123): " + hasSequentialChars(lower));
        System.out.println("Has repeated characters (e.g. aaa): " + hasRepeatedChars(lower));
    }

    /**
     * Converts the numeric score (0-10) into a human-readable rating.
     */
    private static String getStrengthLabel(int score) {
        if (score <= 3) return "Weak";
        if (score <= 6) return "Medium";
        if (score <= 8) return "Strong";
        return "Very Strong";
    }

    /**
     * Generates a random, strong 14-character password using SecureRandom
     * (a cryptographically secure random number generator, unlike java.util.Random).
     */
    private static String suggestStrongerPassword() {
        String upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
        String lower = "abcdefghijklmnopqrstuvwxyz";
        String digits = "0123456789";
        String special = "!@#$%^&*()-_=+";
        String all = upper + lower + digits + special;

        SecureRandom random = new SecureRandom();
        StringBuilder sb = new StringBuilder();

        // Guarantee at least one of each category
        sb.append(upper.charAt(random.nextInt(upper.length())));
        sb.append(lower.charAt(random.nextInt(lower.length())));
        sb.append(digits.charAt(random.nextInt(digits.length())));
        sb.append(special.charAt(random.nextInt(special.length())));

        // Fill the rest randomly
        for (int i = 4; i < 14; i++) {
            sb.append(all.charAt(random.nextInt(all.length())));
        }

        // Shuffle so the guaranteed characters aren't always in the same position
        char[] chars = sb.toString().toCharArray();
        for (int i = chars.length - 1; i > 0; i--) {
            int j = random.nextInt(i + 1);
            char temp = chars[i];
            chars[i] = chars[j];
            chars[j] = temp;
        }

        return new String(chars);
    }

    /**
     * Computes the SHA-256 hash of a string, demonstrating one-way hashing —
     * the core cryptographic concept behind secure password storage.
     */
    private static String sha256Hash(String input) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hashBytes = digest.digest(input.getBytes("UTF-8"));
            StringBuilder hexString = new StringBuilder();
            for (byte b : hashBytes) {
                String hex = Integer.toHexString(0xff & b);
                if (hex.length() == 1) hexString.append('0');
                hexString.append(hex);
            }
            return hexString.toString();
        } catch (NoSuchAlgorithmException | java.io.UnsupportedEncodingException e) {
            return "Error computing hash: " + e.getMessage();
        }
    }
}