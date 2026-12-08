
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Scanner;
import javax.crypto.Mac;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.HexFormat;

public class Main {

    static Scanner sc = new Scanner(System.in);

    public static String hash(String text, String algorithm)
            throws Exception {

        MessageDigest md = MessageDigest.getInstance(algorithm);
        byte[] result = md.digest(text.getBytes("UTF-8"));

        return HexFormat.of().formatHex(result);
    }

    public static String generateSalt() {
        byte[] salt = new byte[16];
        new SecureRandom().nextBytes(salt);
        return HexFormat.of().formatHex(salt);
    }

    public static String pbkdf2(String password, String salt)
            throws Exception {

        PBEKeySpec spec = new PBEKeySpec(
            password.toCharArray(),
            HexFormat.of().parseHex(salt),
            100000,
            256
        );

        SecretKeyFactory factory =
            SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");

        byte[] key = factory.generateSecret(spec).getEncoded();
        spec.clearPassword();

        return HexFormat.of().formatHex(key);
    }

    public static String generateHMAC(String message, String secret)
            throws Exception {

        Mac mac = Mac.getInstance("HmacSHA256");

        SecretKeySpec key = new SecretKeySpec(
            secret.getBytes("UTF-8"),
            "HmacSHA256"
        );

        mac.init(key);

        return HexFormat.of().formatHex(
            mac.doFinal(message.getBytes("UTF-8"))
        );
    }

    public static void main(String[] args) throws Exception {

        while (true) {

            System.out.println("\n================================");
            System.out.println("  CRYPTOGRAPHIC HASH UTILITY");
            System.out.println("================================");
            System.out.println("1. SHA-256");
            System.out.println("2. SHA-512");
            System.out.println("3. Generate Secure Salt");
            System.out.println("4. PBKDF2 Key Derivation");
            System.out.println("5. HMAC Generation & Verification");
            System.out.println("6. File Hash Verification");
            System.out.println("7. Exit");

            System.out.print("Enter choice: ");

            int choice = Integer.parseInt(sc.nextLine());

            switch (choice) {

                case 1:
                    System.out.print("Enter text: ");
                    System.out.println("SHA-256: " +
                        hash(sc.nextLine(), "SHA-256"));
                    break;

                case 2:
                    System.out.print("Enter text: ");
                    System.out.println("SHA-512: " +
                        hash(sc.nextLine(), "SHA-512"));
                    break;

                case 3:
                    System.out.println("Generated Salt: " +
                        generateSalt());
                    break;

                case 4:
                    System.out.print("Enter password: ");
                    String password = sc.nextLine();

                    String salt = generateSalt();

                    System.out.println("Salt: " + salt);
                    System.out.println("Derived Key: " +
                        pbkdf2(password, salt));
                    break;

                case 5:
                    System.out.print("Enter message: ");
                    String message = sc.nextLine();

                    System.out.print("Enter secret: ");
                    String secret = sc.nextLine();

                    String hmac = generateHMAC(message, secret);

                    System.out.println("Generated HMAC: " + hmac);

                    System.out.print("Enter HMAC to verify: ");
                    String supplied = sc.nextLine();

                    System.out.println(
                        MessageDigest.isEqual(
                            hmac.getBytes("UTF-8"),
                            supplied.getBytes("UTF-8")
                        ) ? "HMAC VALID" : "HMAC INVALID"
                    );
                    break;

                case 6:
                    System.out.print("Enter file path: ");
                    String path = sc.nextLine();

                    byte[] file = Files.readAllBytes(Paths.get(path));

                    String checksum = HexFormat.of().formatHex(
                        MessageDigest.getInstance("SHA-256")
                            .digest(file)
                    );

                    System.out.println("File SHA-256: " + checksum);

                    System.out.print("Enter expected checksum: ");
                    String expected = sc.nextLine().trim();

                    System.out.println(
                        checksum.equalsIgnoreCase(expected)
                            ? "FILE INTEGRITY VERIFIED"
                            : "FILE INTEGRITY FAILED"
                    );
                    break;

                case 7:
                    System.out.println("Exiting utility.");
                    return;

                default:
                    System.out.println("Invalid choice!");
            }
        }
    }
}
