package edu.securefin;

import java.nio.CharBuffer;
import java.util.Arrays;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;

@SpringBootApplication
public class SecureFin {
    public static void main(String[] args) {
        if (args.length == 1 && "--admin-verifier".equals(args[0])) {
            printAdminVerifier();
            return;
        }
        SpringApplication.run(SecureFin.class, args);
    }

    private static void printAdminVerifier() {
        var console = System.console();
        if (console == null) {
            throw new IllegalStateException("Run this command in an interactive terminal");
        }
        char[] password = console.readPassword("Choose a demo administrator password: ");
        try {
            if (password == null || !Accounts.acceptable(new String(password))) {
                throw new IllegalArgumentException("Choose an acceptable password of 15 to 128 characters");
            }
            System.out.println(new Argon2PasswordEncoder(16, 32, 1, 19 * 1024, 2)
                    .encode(CharBuffer.wrap(password)));
        } finally {
            if (password != null) {
                Arrays.fill(password, '\0');
            }
        }
    }
}
