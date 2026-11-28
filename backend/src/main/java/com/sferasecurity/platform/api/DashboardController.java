package com.sferasecurity.platform.api;

import com.sferasecurity.platform.api.Dtos.ScanView;
import com.sferasecurity.platform.api.Dtos.SeverityCounts;
import com.sferasecurity.platform.domain.Component;
import com.sferasecurity.platform.domain.Finding;
import com.sferasecurity.platform.domain.SecuritySystem;
import com.sferasecurity.platform.domain.Types.Category;
import com.sferasecurity.platform.domain.Types.FindingStatus;
import com.sferasecurity.platform.domain.Types.ScannerType;
import com.sferasecurity.platform.domain.Types.Severity;
import com.sferasecurity.platform.domain.Types.SlaStatus;
import com.sferasecurity.platform.repo.FindingRepository;
import com.sferasecurity.platform.repo.ScanRepository;
import com.sferasecurity.platform.security.CurrentUser;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.OptionalDouble;
import java.util.UUID;
import java.util.stream.Collectors;
import org.springframework.data.domain.PageRequest;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/dashboard")
public class DashboardController {

    public record TrendPoint(String date, long opened, long resolved, long open) {
    }

    public record ComponentRisk(UUID componentId, String componentName, String systemName, SeverityCounts open,
                                long breached) {
    }

    public record SystemRisk(UUID systemId, String name, int riskScore, SeverityCounts open, long breached) {
    }

    public record Dashboard(SeverityCounts open, Map<com.sferasecurity.platform.domain.Types.Priority, Long> byPriority,
                            long kevOpen, long acceptedRisk, long falsePositives, long assignedToMe, long unassigned,
                            Map<SlaStatus, Long> sla, Map<ScannerType, Long> byScanner,
                            Map<Category, Long> byCategory, long resolvedLast30Days, Double mttrDays,
                            double slaCompliancePct, int systems, int components, List<TrendPoint> trend,
                            List<ComponentRisk> topComponents, List<SystemRisk> systemRisk, List<ScanView> recentScans) {
    }

    private final FindingRepository findings;
    private final ScanRepository scans;
    private final Catalog catalog;

    public DashboardController(FindingRepository findings, ScanRepository scans, Catalog catalog) {
        this.findings = findings;
        this.scans = scans;
        this.catalog = catalog;
    }

    @GetMapping
    @Transactional(readOnly = true)
    public Dashboard get() {
        UUID tenant = CurrentUser.get().tenantId();
        Instant now = Instant.now();
        Catalog.Snapshot snap = catalog.load(tenant);
        List<Finding> open = findings.findByTenantIdAndStatus(tenant, FindingStatus.OPEN);

        Map<SlaStatus, Long> sla = new EnumMap<>(SlaStatus.class);
        for (SlaStatus s : List.of(SlaStatus.BREACHED, SlaStatus.AT_RISK, SlaStatus.ON_TRACK)) {
            sla.put(s, 0L);
        }
        open.forEach(f -> sla.merge(SlaStatus.of(f.getStatus(), f.getDueDate(), now), 1L, Long::sum));

        Map<ScannerType, Long> byScanner = new EnumMap<>(ScannerType.class);
        Arrays.stream(ScannerType.values()).forEach(s -> byScanner.put(s, 0L));
        open.forEach(f -> byScanner.merge(f.getScanner(), 1L, Long::sum));

        Map<Category, Long> byCategory = new EnumMap<>(Category.class);
        Arrays.stream(Category.values()).forEach(c -> byCategory.put(c, 0L));
        open.stream().filter(f -> f.getCategory() != null).forEach(f -> byCategory.merge(f.getCategory(), 1L, Long::sum));

        Instant since30 = now.minus(30, ChronoUnit.DAYS);
        List<Finding> resolved90 = findings.findResolvedSince(tenant, now.minus(90, ChronoUnit.DAYS));
        long resolved30 = resolved90.stream().filter(f -> f.getResolvedAt().isAfter(since30)).count();
        OptionalDouble mttr = resolved90.stream()
                .mapToDouble(f -> Duration.between(f.getFirstSeenAt(), f.getResolvedAt()).toHours() / 24.0).average();
        long resolvedInSla = resolved90.stream().filter(f -> !f.getResolvedAt().isAfter(f.getDueDate())).count();
        long denominator = resolved90.size() + sla.get(SlaStatus.BREACHED);
        double compliance = denominator == 0 ? 100.0
                : Math.round(1000.0 * (resolvedInSla + 0.0) / denominator) / 10.0;

        // Group open findings once and reuse for both risk rankings.
        Map<UUID, List<Finding>> openByComponent = open.stream().collect(Collectors.groupingBy(Finding::getComponentId));
        List<ComponentRisk> top = openByComponent.entrySet().stream()
                .map(e -> {
                    Component c = snap.components().get(e.getKey());
                    SecuritySystem s = snap.systemOf(e.getKey());
                    return new ComponentRisk(e.getKey(), c == null ? "—" : c.getName(), s == null ? "—" : s.getName(),
                            SeverityCounts.of(e.getValue()), breached(e.getValue(), now));
                })
                .sorted(Comparator.comparingLong((ComponentRisk r) -> weight(r.open()) + r.breached() * 6).reversed())
                .limit(6).toList();

        Map<UUID, List<Finding>> openBySystem = open.stream()
                .filter(f -> snap.systemOf(f.getComponentId()) != null)
                .collect(Collectors.groupingBy(f -> snap.systemOf(f.getComponentId()).getId()));
        List<SystemRisk> systemRisk = snap.systems().values().stream()
                .map(s -> {
                    List<Finding> fs = openBySystem.getOrDefault(s.getId(), List.of());
                    SeverityCounts counts = SeverityCounts.of(fs);
                    long b = breached(fs, now);
                    return new SystemRisk(s.getId(), s.getName(), SystemController.riskScore(counts, b), counts, b);
                })
                .sorted(Comparator.comparingInt(SystemRisk::riskScore).reversed())
                .toList();

        List<ScanView> recent = scans.findByTenantIdOrderByQueuedAtDesc(tenant, PageRequest.of(0, 6)).stream()
                .map(s -> ScanView.of(s, snap.components().get(s.getComponentId()), snap.systemOf(s.getComponentId())))
                .toList();

        Double mttrDays = mttr.isPresent() ? Math.round(mttr.getAsDouble() * 10) / 10.0 : null;
        Map<com.sferasecurity.platform.domain.Types.Priority, Long> byPriority =
                new EnumMap<>(com.sferasecurity.platform.domain.Types.Priority.class);
        for (var p : com.sferasecurity.platform.domain.Types.Priority.values()) {
            byPriority.put(p, 0L);
        }
        open.forEach(f -> byPriority.merge(f.getPriority(), 1L, Long::sum));
        UUID me = CurrentUser.get().userId();
        long kevOpen = open.stream().filter(Finding::isKev).count();
        long accepted = findings.findByTenantIdAndStatus(tenant, FindingStatus.ACCEPTED_RISK).size();
        long falsePositives = findings.findByTenantIdAndStatus(tenant, FindingStatus.FALSE_POSITIVE).size();
        long mine = open.stream().filter(f -> me.equals(f.getAssigneeId())).count();
        long unassigned = open.stream().filter(f -> f.getAssigneeId() == null).count();
        return new Dashboard(SeverityCounts.of(open), byPriority, kevOpen, accepted, falsePositives, mine, unassigned,
                sla, byScanner, byCategory, resolved30, mttrDays, compliance,
                snap.systems().size(), snap.components().size(), trend(tenant, open, now), top, systemRisk, recent);
    }

    /** Daily opened / resolved counts for the last 30 days plus the open backlog at each day's end. */
    private List<TrendPoint> trend(UUID tenant, List<Finding> openNow, Instant now) {
        LocalDate today = LocalDate.ofInstant(now, ZoneOffset.UTC);
        LocalDate start = today.minusDays(29);
        Instant since = start.atStartOfDay(ZoneOffset.UTC).toInstant();
        List<Finding> activity = findings.findActivitySince(tenant, since);
        Map<LocalDate, Long> opened = activity.stream().filter(f -> !f.getFirstSeenAt().isBefore(since))
                .collect(Collectors.groupingBy(f -> LocalDate.ofInstant(f.getFirstSeenAt(), ZoneOffset.UTC), Collectors.counting()));
        Map<LocalDate, Long> resolved = activity.stream()
                .filter(f -> f.getResolvedAt() != null && !f.getResolvedAt().isBefore(since))
                .collect(Collectors.groupingBy(f -> LocalDate.ofInstant(f.getResolvedAt(), ZoneOffset.UTC), Collectors.counting()));

        // Walk backwards from today's backlog: backlog(d-1) = backlog(d) - opened(d) + resolved(d).
        Map<LocalDate, Long> backlog = new LinkedHashMap<>();
        long current = openNow.size();
        for (LocalDate d = today; !d.isBefore(start); d = d.minusDays(1)) {
            backlog.put(d, current);
            current = current - opened.getOrDefault(d, 0L) + resolved.getOrDefault(d, 0L);
        }
        List<TrendPoint> points = new ArrayList<>();
        for (LocalDate d = start; !d.isAfter(today); d = d.plusDays(1)) {
            points.add(new TrendPoint(d.toString(), opened.getOrDefault(d, 0L), resolved.getOrDefault(d, 0L),
                    Math.max(0, backlog.get(d))));
        }
        return points;
    }

    private static long breached(List<Finding> fs, Instant now) {
        return fs.stream().filter(f -> SlaStatus.of(f.getStatus(), f.getDueDate(), now) == SlaStatus.BREACHED).count();
    }

    private static long weight(SeverityCounts c) {
        return c.critical() * 10 + c.high() * 5 + c.medium() * 2 + c.low();
    }
}
