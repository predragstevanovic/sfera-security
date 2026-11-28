package com.sferasecurity.platform.scan;

import static org.assertj.core.api.Assertions.assertThat;

import com.sferasecurity.platform.domain.Finding;
import com.sferasecurity.platform.domain.Tenant;
import com.sferasecurity.platform.domain.Types.Category;
import com.sferasecurity.platform.domain.Types.FindingStatus;
import com.sferasecurity.platform.domain.Types.ScannerType;
import com.sferasecurity.platform.domain.Types.Severity;
import com.sferasecurity.platform.domain.Types.SlaStatus;
import java.time.Duration;
import java.time.Instant;
import java.util.EnumSet;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class FindingReconcilerTest {

    private final Tenant tenant = new Tenant("Acme", "acme", "Fintech");
    private final UUID component = UUID.randomUUID();
    private final Instant t0 = Instant.parse("2026-01-01T00:00:00Z");

    private static RawFinding cve(String id, Severity s) {
        return new RawFinding(ScannerType.TRIVY, Category.SCA, id, "title", null, s, "pom.xml", null, "log4j-core",
                "2.14.1", "2.17.1", null);
    }

    @Test
    void newFindingGetsDueDateFromTenantSla() {
        var r = FindingReconciler.reconcile(tenant, component, UUID.randomUUID(),
                List.of(cve("CVE-1", Severity.CRITICAL), cve("CVE-2", Severity.LOW)), List.of(),
                EnumSet.allOf(ScannerType.class), t0);

        assertThat(r.created()).isEqualTo(2);
        Finding critical = r.toSave().stream().filter(f -> f.getRuleId().equals("CVE-1")).findFirst().orElseThrow();
        assertThat(critical.getFirstSeenAt()).isEqualTo(t0);
        assertThat(critical.getDueDate()).isEqualTo(t0.plus(Duration.ofDays(30)));
        Finding low = r.toSave().stream().filter(f -> f.getRuleId().equals("CVE-2")).findFirst().orElseThrow();
        assertThat(low.getDueDate()).isEqualTo(t0.plus(Duration.ofDays(120)));
    }

    @Test
    void existingOpenFindingKeepsFirstSeenAndDueDate() {
        Finding existing = FindingReconciler.reconcile(tenant, component, UUID.randomUUID(),
                List.of(cve("CVE-1", Severity.HIGH)), List.of(), EnumSet.allOf(ScannerType.class), t0).toSave().getFirst();
        Instant later = t0.plus(Duration.ofDays(10));

        var r = FindingReconciler.reconcile(tenant, component, UUID.randomUUID(), List.of(cve("CVE-1", Severity.HIGH)),
                List.of(existing), EnumSet.allOf(ScannerType.class), later);

        assertThat(r.created()).isZero();
        assertThat(r.updated()).isEqualTo(1);
        assertThat(existing.getFirstSeenAt()).isEqualTo(t0);
        assertThat(existing.getDueDate()).isEqualTo(t0.plus(Duration.ofDays(60)));
        assertThat(existing.getLastSeenAt()).isEqualTo(later);
    }

    @Test
    void missingFindingIsResolvedOnlyWhenItsScannerRan() {
        Finding existing = FindingReconciler.reconcile(tenant, component, UUID.randomUUID(),
                List.of(cve("CVE-1", Severity.HIGH)), List.of(), EnumSet.allOf(ScannerType.class), t0).toSave().getFirst();
        Instant later = t0.plus(Duration.ofDays(3));

        var skipped = FindingReconciler.reconcile(tenant, component, UUID.randomUUID(), List.of(), List.of(existing),
                EnumSet.of(ScannerType.SEMGREP), later);
        assertThat(skipped.resolved()).isZero();
        assertThat(existing.getStatus()).isEqualTo(FindingStatus.OPEN);

        var ran = FindingReconciler.reconcile(tenant, component, UUID.randomUUID(), List.of(), List.of(existing),
                EnumSet.of(ScannerType.TRIVY), later);
        assertThat(ran.resolved()).isEqualTo(1);
        assertThat(existing.getStatus()).isEqualTo(FindingStatus.RESOLVED);
        assertThat(existing.getResolvedAt()).isEqualTo(later);
    }

    @Test
    void duplicatesInsideOneReportAreCollapsed() {
        var r = FindingReconciler.reconcile(tenant, component, UUID.randomUUID(),
                List.of(cve("CVE-1", Severity.HIGH), cve("CVE-1", Severity.HIGH)), List.of(),
                EnumSet.allOf(ScannerType.class), t0);
        assertThat(r.created()).isEqualTo(1);
    }

    @Test
    void reappearingResolvedFindingIsReopenedWithFreshClock() {
        Finding f = FindingReconciler.reconcile(tenant, component, UUID.randomUUID(),
                List.of(cve("CVE-1", Severity.CRITICAL)), List.of(), EnumSet.allOf(ScannerType.class), t0).toSave().getFirst();
        f.resolve(t0.plus(Duration.ofDays(5)));
        Instant later = t0.plus(Duration.ofDays(40));

        var r = FindingReconciler.reconcile(tenant, component, UUID.randomUUID(), List.of(cve("CVE-1", Severity.CRITICAL)),
                List.of(f), EnumSet.allOf(ScannerType.class), later);

        assertThat(r.created()).isEqualTo(1);
        assertThat(f.getStatus()).isEqualTo(FindingStatus.OPEN);
        assertThat(f.getResolvedAt()).isNull();
        assertThat(f.getDueDate()).isEqualTo(later.plus(Duration.ofDays(30)));
    }

    @Test
    void fingerprintIsStableAndComponentScoped() {
        RawFinding a = cve("CVE-1", Severity.HIGH);
        assertThat(Fingerprints.of(component, a)).isEqualTo(Fingerprints.of(component, a)).hasSize(64);
        assertThat(Fingerprints.of(component, a)).isNotEqualTo(Fingerprints.of(UUID.randomUUID(), a));
    }

    @Test
    void slaStatusBoundaries() {
        Instant now = t0;
        assertThat(SlaStatus.of(FindingStatus.OPEN, now.minusSeconds(1), now)).isEqualTo(SlaStatus.BREACHED);
        assertThat(SlaStatus.of(FindingStatus.OPEN, now.plus(Duration.ofDays(7)), now)).isEqualTo(SlaStatus.AT_RISK);
        assertThat(SlaStatus.of(FindingStatus.OPEN, now.plus(Duration.ofDays(7)).plusSeconds(1), now)).isEqualTo(SlaStatus.ON_TRACK);
        assertThat(SlaStatus.of(FindingStatus.RESOLVED, now.minusSeconds(1), now)).isEqualTo(SlaStatus.NONE);
    }
}
