package com.sferasecurity.platform.config;

import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "sfera")
public record SferaProperties(Jwt jwt, Cors cors, Scans scans, Demo demo, Fix fix) {

    public record Jwt(String secret, int ttlMinutes) {
    }

    public record Cors(List<String> allowedOrigins) {
    }

    public record Scans(String workDir, String uploadDir, int timeoutMinutes, int maxConcurrent) {
    }

    /** Fix automation: the platform GitHub token and the admins (emails) whose organizations may use it. */
    public record Fix(String githubToken, List<String> trustedAdmins) {
    }

    public record Demo(boolean seed) {
    }
}
