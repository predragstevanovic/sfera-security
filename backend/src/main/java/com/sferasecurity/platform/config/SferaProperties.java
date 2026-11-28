package com.sferasecurity.platform.config;

import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "sfera")
public record SferaProperties(Jwt jwt, Cors cors, Scans scans, Demo demo) {

    public record Jwt(String secret, int ttlMinutes) {
    }

    public record Cors(List<String> allowedOrigins) {
    }

    public record Scans(String workDir, String uploadDir, int timeoutMinutes, int maxConcurrent) {
    }

    public record Demo(boolean seed) {
    }
}
