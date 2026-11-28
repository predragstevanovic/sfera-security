package com.sferasecurity.platform.scan;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.sferasecurity.platform.domain.Finding;
import com.sferasecurity.platform.domain.Tenant;
import com.sferasecurity.platform.domain.Types.Category;
import com.sferasecurity.platform.domain.Types.Criticality;
import com.sferasecurity.platform.domain.Types.FindingStatus;
import com.sferasecurity.platform.domain.Types.Priority;
import com.sferasecurity.platform.domain.Types.ScannerType;
import com.sferasecurity.platform.domain.Types.Severity;
import com.sferasecurity.platform.domain.Types.Workflow;
import com.sferasecurity.platform.remediation.NotificationService;
import com.sferasecurity.platform.remediation.PriorityEngine;
import java.time.Duration;
import java.time.Instant;
import java.util.EnumSet;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class RemediationRulesTest {

    private final Tenant tenant = new Tenant("Acme", "acme", "Fintech");
    private final UUID component = UUID.randomUUID();
    private final Instant now = Instant.parse("2026-06-01T00:00:00Z");

    private Finding finding(Severity s, String rule) {
        RawFinding raw = new RawFinding(ScannerType.TRIVY, Category.SCA, rule, "t", null, s, "pom.xml", null, "lib", "1", "2", null);
        return FindingReconciler.reconcile(tenant, component, UUID.randomUUID(), List.of(raw), List.of(),
                EnumSet.allOf(ScannerType.class), now).toSave().getFirst();
    }

    @Test
    void knownExploitedHighOutranksPlainCritical() {
        Finding kevHigh = finding(Severity.HIGH, "CVE-2021-1");
        kevHigh.applyIntel(true, 0.9);
        Finding critical = finding(Severity.CRITICAL, "CVE-2021-2");
        critical.applyIntel(false, 0.001);

        var a = PriorityEngine.score(kevHigh, Criticality.MEDIUM, now);
        var b = PriorityEngine.score(critical, Criticality.MEDIUM, now);
        assertThat(a.score()).isGreaterThan(b.score());
        assertThat(a.priority()).isEqualTo(Priority.P1);
    }

    @Test
    void businessCriticalityAndBreachRaisePriority() {
        Finding f = finding(Severity.MEDIUM, "CVE-2021-3");
        int low = PriorityEngine.score(f, Criticality.LOW, now).score();
        int high = PriorityEngine.score(f, Criticality.CRITICAL, now).score();
        int breached = PriorityEngine.score(f, Criticality.CRITICAL, now.plus(Duration.ofDays(200))).score();
        assertThat(high).isGreaterThan(low);
        assertThat(breached).isGreaterThan(high);
    }

    @Test
    void falsePositiveStaysSuppressedAcrossScans() {
        Finding f = finding(Severity.HIGH, "CVE-2021-4");
        f.markFalsePositive("not reachable", "ciso");
        RawFinding again = new RawFinding(ScannerType.TRIVY, Category.SCA, "CVE-2021-4", "t", null, Severity.HIGH,
                "pom.xml", null, "lib", "1", "2", null);

        var seen = FindingReconciler.reconcile(tenant, component, UUID.randomUUID(), List.of(again), List.of(f),
                EnumSet.allOf(ScannerType.class), now.plus(Duration.ofDays(1)));
        assertThat(seen.created()).isZero();
        assertThat(f.getStatus()).isEqualTo(FindingStatus.FALSE_POSITIVE);

        var missing = FindingReconciler.reconcile(tenant, component, UUID.randomUUID(), List.of(), List.of(f),
                EnumSet.allOf(ScannerType.class), now.plus(Duration.ofDays(2)));
        assertThat(missing.resolved()).isZero();
        assertThat(f.getStatus()).isEqualTo(FindingStatus.FALSE_POSITIVE);
    }

    @Test
    void acceptedRiskIsResolvedWhenTheCodeIsFixed() {
        Finding f = finding(Severity.HIGH, "CVE-2021-5");
        f.acceptRisk("WAF", now.plus(Duration.ofDays(30)), "ciso");
        var r = FindingReconciler.reconcile(tenant, component, UUID.randomUUID(), List.of(), List.of(f),
                EnumSet.allOf(ScannerType.class), now.plus(Duration.ofDays(3)));
        assertThat(r.resolved()).isEqualTo(1);
        assertThat(f.getStatus()).isEqualTo(FindingStatus.RESOLVED);
    }

    @Test
    void reopenedRegressionResetsWorkflowAndException() {
        Finding f = finding(Severity.HIGH, "CVE-2021-6");
        f.setWorkflow(Workflow.READY_FOR_RETEST);
        f.resolve(now);
        f.reopen(now.plus(Duration.ofDays(5)), now.plus(Duration.ofDays(65)), UUID.randomUUID());
        assertThat(f.getWorkflow()).isEqualTo(Workflow.TRIAGE);
        assertThat(f.getStatus()).isEqualTo(FindingStatus.OPEN);
    }

    @Test
    void webhookTargetsMustBePublicHttps() {
        assertThatThrownBy(() -> NotificationService.validateTarget("http://example.com/hook")).hasMessageContaining("https");
        assertThatThrownBy(() -> NotificationService.validateTarget("https://127.0.0.1/hook")).hasMessageContaining("private");
        assertThatThrownBy(() -> NotificationService.validateTarget("https://10.0.0.5/hook")).hasMessageContaining("private");
        assertThatThrownBy(() -> NotificationService.validateTarget("https://169.254.169.254/latest")).hasMessageContaining("private");
        assertThatThrownBy(() -> NotificationService.validateTarget("https://user:pw@example.com/")).hasMessageContaining("https");
    }

    @Test
    void csvCellsDefuseFormulaInjection() {
        assertThat(com.sferasecurity.platform.api.FindingControllerAccess.cell("=HYPERLINK(\"x\")")).isEqualTo("\"'=HYPERLINK(\"\"x\"\")\"");
        assertThat(com.sferasecurity.platform.api.FindingControllerAccess.cell("plain")).isEqualTo("\"plain\"");
    }
}
