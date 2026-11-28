package com.sferasecurity.platform.api;

import com.sferasecurity.platform.domain.Component;
import com.sferasecurity.platform.domain.Finding;
import com.sferasecurity.platform.domain.Scan;
import com.sferasecurity.platform.domain.SecuritySystem;
import com.sferasecurity.platform.domain.Types.Category;
import com.sferasecurity.platform.domain.Types.ComponentType;
import com.sferasecurity.platform.domain.Types.Criticality;
import com.sferasecurity.platform.domain.Types.FindingStatus;
import com.sferasecurity.platform.domain.Types.LanguageStack;
import com.sferasecurity.platform.domain.Types.ScanStatus;
import com.sferasecurity.platform.domain.Types.ScannerType;
import com.sferasecurity.platform.domain.Types.Severity;
import com.sferasecurity.platform.domain.Types.SlaStatus;
import com.sferasecurity.platform.domain.Types.SourceType;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/** Request and response records of the REST API. */
public final class Dtos {

    private Dtos() {
    }

    public record SeverityCounts(long critical, long high, long medium, long low) {
        public static SeverityCounts of(List<Finding> open) {
            return new SeverityCounts(
                    open.stream().filter(f -> f.getSeverity() == Severity.CRITICAL).count(),
                    open.stream().filter(f -> f.getSeverity() == Severity.HIGH).count(),
                    open.stream().filter(f -> f.getSeverity() == Severity.MEDIUM).count(),
                    open.stream().filter(f -> f.getSeverity() == Severity.LOW).count());
        }

        public long total() {
            return critical + high + medium + low;
        }
    }

    public record SystemRequest(@NotBlank @Size(max = 120) String name,
                                @Size(max = 500) String description,
                                @Size(max = 120) String owner,
                                @NotNull Criticality businessCriticality) {
    }

    public record SystemView(UUID id, String name, String description, String owner, Criticality businessCriticality,
                             Instant createdAt, int componentCount, SeverityCounts openFindings, long breached,
                             int riskScore) {
    }

    public record ComponentRequest(@NotBlank @Size(max = 120) String name,
                                   @NotNull ComponentType componentType,
                                   @NotNull LanguageStack languageStack,
                                   @NotNull SourceType sourceType,
                                   @Size(max = 400) String repositoryUrl,
                                   @Size(max = 120) String branch) {
    }

    public record ComponentView(UUID id, UUID systemId, String systemName, String name, ComponentType componentType,
                                LanguageStack languageStack, String detectedStack,
                                SourceType sourceType, String repositoryUrl, String branch, String archiveName,
                                Instant createdAt, Instant lastScanAt, SeverityCounts openFindings,
                                ScanStatus lastScanStatus) {
    }

    public record ScanView(UUID id, UUID componentId, String componentName, UUID systemId, String systemName,
                           ScanStatus status, String triggeredBy, Instant queuedAt, Instant startedAt,
                           Instant finishedAt, Long durationSeconds, int newFindings, int updatedFindings,
                           int resolvedFindings, String scannerSummary, String errorMessage) {

        public static ScanView of(Scan s, Component c, SecuritySystem sys) {
            Long duration = s.getStartedAt() != null && s.getFinishedAt() != null
                    ? Duration.between(s.getStartedAt(), s.getFinishedAt()).toSeconds() : null;
            return new ScanView(s.getId(), s.getComponentId(), c == null ? "—" : c.getName(),
                    sys == null ? null : sys.getId(), sys == null ? "—" : sys.getName(), s.getStatus(),
                    s.getTriggeredBy(), s.getQueuedAt(), s.getStartedAt(), s.getFinishedAt(), duration,
                    s.getNewFindings(), s.getUpdatedFindings(), s.getResolvedFindings(), s.getScannerSummary(),
                    s.getErrorMessage());
        }
    }

    public record FindingView(UUID id, UUID componentId, String componentName, UUID systemId, String systemName,
                              ScannerType scanner, Category category, String ruleId, String title, String description,
                              Severity severity, String filePath, Integer lineNumber, String packageName,
                              String installedVersion, String fixedVersion, String referenceUrl,
                              FindingStatus status, Instant firstSeenAt, Instant lastSeenAt, Instant dueDate,
                              Instant resolvedAt, SlaStatus slaStatus, Long daysRemaining) {

        public static FindingView of(Finding f, Component c, SecuritySystem s, Instant now) {
            SlaStatus sla = SlaStatus.of(f.getStatus(), f.getDueDate(), now);
            Long days = f.getStatus() == FindingStatus.OPEN
                    ? Math.floorDiv(Duration.between(now, f.getDueDate()).toHours(), 24) : null;
            return new FindingView(f.getId(), f.getComponentId(), c == null ? "—" : c.getName(),
                    s == null ? null : s.getId(), s == null ? "—" : s.getName(), f.getScanner(), f.getCategory(), f.getRuleId(),
                    f.getTitle(), f.getDescription(), f.getSeverity(), f.getFilePath(), f.getLineNumber(),
                    f.getPackageName(), f.getInstalledVersion(), f.getFixedVersion(), f.getReferenceUrl(),
                    f.getStatus(), f.getFirstSeenAt(), f.getLastSeenAt(), f.getDueDate(), f.getResolvedAt(), sla,
                    days);
        }
    }

    public record PageView<T>(List<T> items, long total, int page, int size, Map<String, Long> facets) {
    }

    public record SlaPolicy(@Min(1) @Max(365) int criticalDays, @Min(1) @Max(365) int highDays,
                            @Min(1) @Max(365) int mediumDays, @Min(1) @Max(730) int lowDays) {
    }

    public record TenantView(UUID id, String name, String slug, String industry, Instant createdAt, SlaPolicy sla) {
    }

    public record TenantUpdate(@NotBlank @Size(max = 120) String name, @Size(max = 80) String industry) {
    }
}
