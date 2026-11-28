package com.sferasecurity.platform.security;

import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;

/** Simple in-memory brute-force guard: 8 failed logins per email within 10 minutes locks it out. */
@Component
public class LoginThrottle {

    private static final int MAX_FAILURES = 8;
    private static final Duration WINDOW = Duration.ofMinutes(10);

    private record Window(int failures, Instant startedAt) {
    }

    private final Map<String, Window> failures = new ConcurrentHashMap<>();

    public void check(String key) {
        Window w = failures.get(key);
        if (w != null && w.failures() >= MAX_FAILURES && w.startedAt().plus(WINDOW).isAfter(Instant.now())) {
            throw new ResponseStatusException(HttpStatus.TOO_MANY_REQUESTS, "Too many failed attempts, try again later");
        }
    }

    public void failed(String key) {
        Instant now = Instant.now();
        failures.compute(key, (k, w) -> w == null || w.startedAt().plus(WINDOW).isBefore(now)
                ? new Window(1, now) : new Window(w.failures() + 1, w.startedAt()));
        if (failures.size() > 50_000) {
            failures.clear();
        }
    }

    public void succeeded(String key) {
        failures.remove(key);
    }
}
