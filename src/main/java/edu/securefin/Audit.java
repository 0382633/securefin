package edu.securefin;

import java.time.OffsetDateTime;
import java.util.List;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

@Service
class Audit {
    private final JdbcTemplate jdbc;

    Audit(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    record Event(OffsetDateTime time, Long actor, String action, Long target) {}

    void record(Long actor, String event, Long target) {
        jdbc.update("INSERT INTO audit_events (actor_id,event_type,target_id) VALUES (?,?,?)",
                actor, event, target);
    }

    List<Event> recent() {
        return jdbc.query("""
                SELECT occurred_at,actor_id,event_type,target_id FROM audit_events
                ORDER BY id DESC LIMIT 100
                """, (rs, row) -> new Event(rs.getObject(1, OffsetDateTime.class),
                rs.getObject(2, Long.class), rs.getString(3), rs.getObject(4, Long.class)));
    }
}
