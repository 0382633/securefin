package edu.securefin;

import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.Semaphore;

import org.springframework.stereotype.Component;

@Component
class AttemptLimits {
    private static final long MINUTE = 60_000L;
    private final Map<Long, Failure> failures = new HashMap<>();
    private final Semaphore passwordJobs = new Semaphore(4);
    private long windowStart;
    private int requests;

    private record Failure(long start, int count, long retryAfter) {}

    synchronized boolean admitRequest() {
        long now = System.currentTimeMillis();
        if (now - windowStart >= MINUTE) {
            windowStart = now;
            requests = 0;
            failures.values().removeIf(failure -> now - failure.start() >= 15 * MINUTE);
        }
        return requests < 60 && ++requests > 0;
    }

    boolean acquirePasswordSlot() {
        return passwordJobs.tryAcquire();
    }

    void releasePasswordSlot() {
        passwordJobs.release();
    }

    synchronized boolean allowed(long key) {
        Failure failure = failures.get(key);
        return failure == null || System.currentTimeMillis() >= failure.retryAfter();
    }

    synchronized void outcome(long key, boolean success) {
        if (success) {
            failures.remove(key);
            return;
        }
        long now = System.currentTimeMillis();
        Failure previous = failures.get(key);
        boolean expired = previous == null || now - previous.start() >= 15 * MINUTE;
        int count = expired ? 1 : previous.count() + 1;
        long delay = count < 5 ? 0 : 1000L << Math.min(count - 5, 6);
        failures.put(key, new Failure(expired ? now : previous.start(), count, now + delay));
    }
}
