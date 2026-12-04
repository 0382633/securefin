package edu.securefin;

import java.time.OffsetDateTime;
import java.util.List;
import java.util.UUID;
import org.slf4j.MDC;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

@Service
class Audit {
    private final JdbcTemplate jdbc;

    Audit(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    record Event(OffsetDateTime time, Long actor, String action, Long target, UUID requestId) {}

    void record(Long actor, String event, Long target) {
        String requestId = MDC.get("requestId");
        UUID correlation = requestId == null ? UUID.randomUUID() : UUID.fromString(requestId);
        jdbc.update("INSERT INTO audit_events (actor_id,event_type,target_id,request_id) VALUES (?,?,?,?)",
                actor, event, target, correlation);
    }

    List<Event> recent() {
        return jdbc.query("""
                SELECT occurred_at,actor_id,event_type,target_id,request_id FROM audit_events
                ORDER BY id DESC LIMIT 100
                """, (rs, row) -> new Event(rs.getObject(1, OffsetDateTime.class),
                rs.getObject(2, Long.class), rs.getString(3), rs.getObject(4, Long.class), rs.getObject(5, UUID.class)));
    }
}
