package com.sferasecurity.platform.domain;

import java.time.Duration;
import java.time.Instant;

/** Shared enumerations of the Sfera domain. */
public final class Types {

    private Types() {
    }

    public enum Role { ADMIN, ANALYST, VIEWER }

    public enum Criticality { CRITICAL, HIGH, MEDIUM, LOW }

    public enum LanguageStack { JAVA_MAVEN, NODE_NPM, PYTHON_PIP, GO, DOCKER_ONLY, SQL_DDL, DATA_ENGINEERING, POLYGLOT }

    public enum ComponentType { APPLICATION, DATABASE, DATA_PIPELINE }

    public enum SourceType { GITHUB, ARCHIVE }

    public enum ScanStatus { QUEUED, RUNNING, COMPLETED, FAILED }

    public enum ScannerType { TRIVY, GRYPE, SEMGREP, GITLEAKS, TRUFFLEHOG }

    /** What kind of security check produced a finding. */
    public enum Category { SCA, CONTAINER, IAC, SAST, SECRET }

    /** OPEN counts against SLA; ACCEPTED_RISK and FALSE_POSITIVE are exceptions that pause it. */
    public enum FindingStatus { OPEN, RESOLVED, ACCEPTED_RISK, FALSE_POSITIVE }

    /** Remediation workflow of an open finding. */
    public enum Workflow { TRIAGE, CONFIRMED, IN_PROGRESS, READY_FOR_RETEST }

    public enum Priority { P1, P2, P3, P4 }

    public enum ScanCadence { NONE, DAILY, WEEKLY }

    public enum CampaignStatus { ACTIVE, COMPLETED }

    public enum ActivityKind { COMMENT, EVENT }

    public enum WebhookEvent { FINDING_CRITICAL, SLA_BREACHED, SCAN_COMPLETED, SCAN_FAILED, RISK_ACCEPTED }

    public enum Severity {
        CRITICAL, HIGH, MEDIUM, LOW;

        /** Maps any scanner-specific severity label onto the four Sfera levels. */
        public static Severity normalize(String raw) {
            if (raw == null) {
                return LOW;
            }
            return switch (raw.trim().toUpperCase()) {
                case "CRITICAL" -> CRITICAL;
                case "HIGH", "ERROR" -> HIGH;
                case "MEDIUM", "MODERATE", "WARNING" -> MEDIUM;
                default -> LOW;
            };
        }
    }

    public enum SlaStatus {
        BREACHED, AT_RISK, ON_TRACK, NONE;

        public static final Duration AT_RISK_WINDOW = Duration.ofDays(7);

        public static SlaStatus of(FindingStatus status, Instant dueDate, Instant now) {
            if (status != FindingStatus.OPEN || dueDate == null) {
                return NONE;
            }
            if (now.isAfter(dueDate)) {
                return BREACHED;
            }
            return Duration.between(now, dueDate).compareTo(AT_RISK_WINDOW) <= 0 ? AT_RISK : ON_TRACK;
        }
    }
}
