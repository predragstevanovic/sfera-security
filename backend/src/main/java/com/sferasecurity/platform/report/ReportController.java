package com.sferasecurity.platform.report;

import com.sferasecurity.platform.api.AuditService;
import com.sferasecurity.platform.domain.Component;
import com.sferasecurity.platform.domain.Finding;
import com.sferasecurity.platform.domain.Scan;
import com.sferasecurity.platform.domain.SecuritySystem;
import com.sferasecurity.platform.domain.Tenant;
import com.sferasecurity.platform.repo.ComponentRepository;
import com.sferasecurity.platform.repo.FindingRepository;
import com.sferasecurity.platform.repo.ScanRepository;
import com.sferasecurity.platform.repo.SystemRepository;
import com.sferasecurity.platform.repo.TenantRepository;
import com.sferasecurity.platform.security.CurrentUser;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import org.springframework.data.domain.PageRequest;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/api/reports")
public class ReportController {

    private final PdfReportService pdf;
    private final TenantRepository tenants;
    private final SystemRepository systems;
    private final ComponentRepository components;
    private final FindingRepository findings;
    private final ScanRepository scans;
    private final AuditService audit;

    public ReportController(PdfReportService pdf, TenantRepository tenants, SystemRepository systems,
                            ComponentRepository components, FindingRepository findings, ScanRepository scans,
                            AuditService audit) {
        this.pdf = pdf;
        this.tenants = tenants;
        this.systems = systems;
        this.components = components;
        this.findings = findings;
        this.scans = scans;
        this.audit = audit;
    }

    @GetMapping("/systems/{systemId}.pdf")
    @Transactional
    public ResponseEntity<byte[]> system(@PathVariable UUID systemId) {
        CurrentUser user = CurrentUser.get();
        Tenant tenant = tenants.findById(user.tenantId()).orElseThrow();
        SecuritySystem system = systems.findByIdAndTenantId(systemId, user.tenantId())
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "System not found"));
        List<Component> comps = components.findByTenantIdAndSystemIdOrderByName(user.tenantId(), systemId);
        List<Finding> all = new ArrayList<>();
        List<Scan> recent = new ArrayList<>();
        for (Component c : comps) {
            all.addAll(findings.findByComponentId(c.getId()));
            recent.addAll(scans.findByTenantIdAndComponentIdOrderByQueuedAtDesc(user.tenantId(), c.getId(), PageRequest.of(0, 3)));
        }
        recent.sort((a, b) -> b.getQueuedAt().compareTo(a.getQueuedAt()));
        byte[] body = pdf.systemReport(tenant, system, comps, all, recent.stream().limit(10).toList());
        audit.record(user, "REPORT_EXPORTED", "SYSTEM", systemId, system.getName());
        return file(body, "sfera-" + slug(system.getName()) + "-" + LocalDate.now() + ".pdf");
    }

    @GetMapping("/scans/{scanId}.pdf")
    @Transactional
    public ResponseEntity<byte[]> scan(@PathVariable UUID scanId) {
        CurrentUser user = CurrentUser.get();
        Tenant tenant = tenants.findById(user.tenantId()).orElseThrow();
        Scan scan = scans.findByIdAndTenantId(scanId, user.tenantId())
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Scan not found"));
        Component component = components.findByIdAndTenantId(scan.getComponentId(), user.tenantId()).orElseThrow();
        SecuritySystem system = systems.findByIdAndTenantId(component.getSystemId(), user.tenantId()).orElse(null);
        byte[] body = pdf.scanReport(tenant, system, component, scan,
                findings.findByTenantIdAndLastScanId(user.tenantId(), scanId));
        audit.record(user, "REPORT_EXPORTED", "SCAN", scanId, component.getName());
        return file(body, "sfera-scan-" + slug(component.getName()) + "-" + LocalDate.now() + ".pdf");
    }

    private static ResponseEntity<byte[]> file(byte[] body, String name) {
        return ResponseEntity.ok()
                .contentType(MediaType.APPLICATION_PDF)
                .header(HttpHeaders.CONTENT_DISPOSITION, ContentDisposition.attachment().filename(name).build().toString())
                .body(body);
    }

    private static String slug(String s) {
        String out = s.toLowerCase().replaceAll("[^a-z0-9]+", "-").replaceAll("(^-|-$)", "");
        return out.isEmpty() ? "report" : out;
    }
}
