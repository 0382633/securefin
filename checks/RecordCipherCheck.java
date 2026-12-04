package edu.securefin;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.util.Arrays;
import java.util.UUID;
import javax.crypto.KeyGenerator;

public class RecordCipherCheck {
    public static void main(String[] args) throws Exception {
        var file = Files.createTempFile("securefin-check-", ".p12");
        char[] password = UUID.randomUUID().toString().toCharArray();
        try {
            var store = KeyStore.getInstance("PKCS12");
            store.load(null, password);
            var generator = KeyGenerator.getInstance("AES");
            generator.init(256);
            for (String alias : new String[] {"records-v1", "records-v2"}) {
                store.setEntry(alias, new KeyStore.SecretKeyEntry(generator.generateKey()),
                        new KeyStore.PasswordProtection(password));
            }
            try (var output = Files.newOutputStream(file)) {
                store.store(output, password);
            }

            var cipher = new RecordCipher(file, password, "records-v1");
            UUID id = UUID.randomUUID();
            byte[] plaintext = "Fictional Demo Record".getBytes(StandardCharsets.UTF_8);
            var first = cipher.encrypt(12, id, plaintext);
            var second = cipher.encrypt(12, id, plaintext);
            require(Arrays.equals(plaintext, cipher.decrypt(12, id, first)), "Round trip failed");
            require(!Arrays.equals(first.nonce(), second.nonce()), "Nonce was repeated");
            require(!Arrays.equals(first.ciphertext(), second.ciphertext()), "Ciphertext was repeated");
            var rotated = new RecordCipher(file, password, "records-v2");
            require(Arrays.equals(plaintext, rotated.decrypt(12, id, first)), "Old key read failed");
            require("records-v2".equals(rotated.encrypt(12, id, plaintext).keyId()), "New key was not used");
            reject(cipher, 13, id, first);
            reject(cipher, 12, UUID.randomUUID(), first);
            byte[] damaged = first.ciphertext().clone();
            damaged[0] ^= 1;
            reject(cipher, 12, id, new RecordCipher.Encrypted(first.keyId(), first.nonce(), damaged));
            System.out.println("PASS: AES-GCM round trip, fresh nonce, rotation, owner binding, record binding and integrity.");
        } finally {
            Arrays.fill(password, '\0');
            Files.deleteIfExists(file);
        }
    }

    private static void require(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError(message);
        }
    }

    private static void reject(RecordCipher cipher, long owner, UUID id, RecordCipher.Encrypted value)
            throws Exception {
        try {
            cipher.decrypt(owner, id, value);
        } catch (GeneralSecurityException expected) {
            return;
        }
        throw new AssertionError("Unexpected decryption success");
    }
}
