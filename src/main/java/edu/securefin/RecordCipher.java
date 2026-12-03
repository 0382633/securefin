package edu.securefin;

import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.util.UUID;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

final class RecordCipher {
    private static final SecureRandom RANDOM = new SecureRandom();
    private final KeyStore store;
    private final char[] password;
    private final String activeKey;

    record Encrypted(String keyId, byte[] nonce, byte[] ciphertext) {}

    RecordCipher(Path file, char[] password, String activeKey) throws Exception {
        this.password = password.clone();
        this.activeKey = activeKey;
        store = KeyStore.getInstance("PKCS12");
        try (var input = Files.newInputStream(file)) {
            store.load(input, password);
        }
        key(activeKey);
    }

    Encrypted encrypt(long owner, UUID id, byte[] data) throws GeneralSecurityException {
        byte[] nonce = new byte[12];
        RANDOM.nextBytes(nonce);
        return new Encrypted(activeKey, nonce, apply(Cipher.ENCRYPT_MODE, owner, id, activeKey, nonce, data));
    }

    byte[] decrypt(long owner, UUID id, Encrypted data) throws GeneralSecurityException {
        return apply(Cipher.DECRYPT_MODE, owner, id, data.keyId(), data.nonce(), data.ciphertext());
    }

    private byte[] apply(int mode, long owner, UUID id, String alias, byte[] nonce, byte[] data)
            throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(mode, key(alias), new GCMParameterSpec(128, nonce));
        cipher.updateAAD(ByteBuffer.allocate(24).putLong(owner)
                .putLong(id.getMostSignificantBits()).putLong(id.getLeastSignificantBits()).array());
        return cipher.doFinal(data);
    }

    private synchronized SecretKey key(String alias) throws GeneralSecurityException {
        if (!(store.getKey(alias, password) instanceof SecretKey key)
                || !"AES".equals(key.getAlgorithm()) || key.getEncoded().length != 32) {
            throw new GeneralSecurityException("Required record key is unavailable");
        }
        return key;
    }
}
