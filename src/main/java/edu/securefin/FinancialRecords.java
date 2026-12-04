package edu.securefin;

import java.io.IOException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.UUID;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

@Service
class FinancialRecords {
    private final JdbcTemplate jdbc;
    private final Accounts accounts;
    private final Audit audit;
    private final ObjectMapper json;
    private final RecordCipher cipher;

    record Details(String holder, String bank, String number) {
        boolean valid() {
            return validName(holder) && validName(bank) && number.matches("[0-9]{6,20}");
        }

        private static boolean validName(String value) {
            return value.length() <= 100 && value.matches("[\\p{L}\\p{M}0-9 .&'’()/-]+")
                    && value.codePoints().anyMatch(Character::isLetterOrDigit);
        }
    }

    private record Stored(UUID id, RecordCipher.Encrypted encrypted) {}

    static class UnreadableRecord extends RuntimeException {
        UnreadableRecord(Exception cause) {
            super(cause);
        }
    }

    FinancialRecords(JdbcTemplate jdbc, Accounts accounts, Audit audit, ObjectMapper json,
                     @Value("${SF_DATA_STORE}") String path,
                     @Value("${SF_DATA_PASSWORD}") String password,
                     @Value("${SF_ACTIVE_KEY:records-v1}") String keyAlias) throws Exception {
        this.jdbc = jdbc;
        this.accounts = accounts;
        this.audit = audit;
        this.json = json;
        this.cipher = new RecordCipher(Path.of(path), password.toCharArray(), keyAlias);
    }

    Details view(Security.Identity identity) {
        requireCustomer(identity, false);
        Stored row = lookup(identity.id());
        if (row == null) {
            return null;
        }
        Details result = decrypt(identity.id(), row);
        audit.record(identity.id(), "RECORD_VIEWED", null);
        return result;
    }

    @Transactional
    public void save(Security.Identity identity, Details details, boolean create) {
        requireCustomer(identity, true);
        if (!details.valid()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
        }
        long owner = identity.id();
        Stored existing = lookup(owner);
        if (create == (existing != null)) {
            throw new ResponseStatusException(HttpStatus.CONFLICT);
        }
        UUID id = create ? UUID.randomUUID() : existing.id();
        if (!create) {
            decrypt(owner, existing);
        }
        try {
            var protectedData = cipher.encrypt(owner, id, json.writeValueAsBytes(details));
            if (create) {
                jdbc.update("INSERT INTO records(id,customer_id,key_id,nonce,ciphertext) VALUES (?,?,?,?,?)",
                        id, owner, protectedData.keyId(), protectedData.nonce(), protectedData.ciphertext());
            } else {
                jdbc.update("UPDATE records SET key_id=?, nonce=?, ciphertext=? WHERE customer_id=? AND id=?",
                        protectedData.keyId(), protectedData.nonce(), protectedData.ciphertext(), owner, id);
            }
            audit.record(owner, create ? "RECORD_CREATED" : "RECORD_UPDATED", null);
        } catch (GeneralSecurityException | IOException failure) {
            throw new UnreadableRecord(failure);
        }
    }

    private void requireCustomer(Security.Identity identity, boolean lock) {
        if (!"CUSTOMER".equals(identity.role()) || !Security.isCurrent(accounts.state(identity.id(), lock), identity)) {
            throw new AccessDeniedException("Customer account unavailable");
        }
    }

    private Stored lookup(long owner) {
        return jdbc.query("SELECT id,key_id,nonce,ciphertext FROM records WHERE customer_id = ?",
                (rs, row) -> new Stored(rs.getObject(1, UUID.class),
                        new RecordCipher.Encrypted(rs.getString(2), rs.getBytes(3), rs.getBytes(4))), owner)
                .stream().findFirst().orElse(null);
    }

    private Details decrypt(long owner, Stored row) {
        try {
            return json.readValue(cipher.decrypt(owner, row.id(), row.encrypted()), Details.class);
        } catch (GeneralSecurityException | IOException failure) {
            throw new UnreadableRecord(failure);
        }
    }
}
