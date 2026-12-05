package edu.securefin;

import java.util.List;
import java.util.Locale;
import java.util.Set;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
class Accounts {
    static final int MIN_PASSWORD_LENGTH = 15;
    private final JdbcTemplate jdbc;
    private final PasswordEncoder passwords;
    private final Audit audit;
    private static final Set<String> BLOCKED = Set.of("passwordpassword", "password123456789",
            "123456789012345", "qwertyuiopasdfgh", "letmeinletmein123", "correcthorsebatterystaple");

    Accounts(JdbcTemplate jdbc, PasswordEncoder passwords, Audit audit) {
        this.jdbc = jdbc;
        this.passwords = passwords;
        this.audit = audit;
    }

    record Account(long id, String username, String role, boolean enabled, long version) {}
    record Login(Account account, String hash) {}

    static String normalize(String value) {
        return value.strip().toLowerCase(Locale.ROOT);
    }

    Login findLogin(String identifier) {
        return jdbc.query("""
                SELECT id, username, role, enabled, session_version, password_hash
                FROM accounts WHERE username = ? OR email = ?
                """, (rs, row) -> new Login(new Account(rs.getLong(1), rs.getString(2),
                rs.getString(3), rs.getBoolean(4), rs.getLong(5)), rs.getString(6)),
                identifier, identifier).stream().findFirst().orElse(null);
    }

    Account state(long id, boolean lock) {
        String sql = "SELECT id, username, role, enabled, session_version FROM accounts WHERE id = ?";
        return jdbc.query(lock ? sql + " FOR NO KEY UPDATE" : sql,
                (rs, row) -> new Account(rs.getLong(1), rs.getString(2), rs.getString(3),
                        rs.getBoolean(4), rs.getLong(5)), id).stream().findFirst().orElse(null);
    }

    @Transactional
    boolean register(String username, String email, String password) {
        if (!username.matches("[a-z0-9._-]{3,32}") || email.length() > 254
                || !email.matches("[a-z0-9._%+\\-]+@[a-z0-9.-]+\\.[a-z]{2,}")
                || !acceptable(password)
                || normalize(password).equals(username) || normalize(password).equals(email)) {
            return false;
        }
        int inserted = jdbc.update("""
                INSERT INTO accounts (username, email, password_hash) VALUES (?, ?, ?)
                ON CONFLICT DO NOTHING
                """, username, email, passwords.encode(password));
        if (inserted == 1) {
            audit.record(null, "CUSTOMER_REGISTERED", null);
        }
        return inserted == 1;
    }

    static boolean acceptable(String password) {
        int length = password.codePointCount(0, password.length());
        return length >= MIN_PASSWORD_LENGTH && length <= 128 && !BLOCKED.contains(normalize(password));
    }

    List<Account> customers() {
        return jdbc.query("""
                SELECT id, username, role, enabled, session_version FROM accounts
                WHERE role = 'CUSTOMER' ORDER BY id LIMIT 200
                """, (rs, row) -> new Account(rs.getLong(1), rs.getString(2), rs.getString(3),
                rs.getBoolean(4), rs.getLong(5)));
    }

    @Transactional
    void setEnabled(long actor, long target, boolean enabled) {
        int changed = jdbc.update("""
                UPDATE accounts SET enabled = ?, session_version = session_version + 1
                WHERE id = ? AND role = 'CUSTOMER' AND enabled <> ?
                """, enabled, target, enabled);
        if (changed == 1) {
            audit.record(actor, enabled ? "CUSTOMER_ENABLED" : "CUSTOMER_DISABLED", target);
        }
    }
}
