package com.sferasecurity.platform.api;

import com.sferasecurity.platform.api.Dtos.FindingView;
import com.sferasecurity.platform.api.Dtos.PageView;
import com.sferasecurity.platform.domain.Component;
import com.sferasecurity.platform.domain.Finding;
import com.sferasecurity.platform.domain.Types.Category;
import com.sferasecurity.platform.domain.Types.ComponentType;
import com.sferasecurity.platform.domain.Types.FindingStatus;
import com.sferasecurity.platform.domain.Types.ScannerType;
import com.sferasecurity.platform.domain.Types.Severity;
import com.sferasecurity.platform.domain.Types.SlaStatus;
import com.sferasecurity.platform.repo.FindingRepository;
import com.sferasecurity.platform.security.CurrentUser;
import jakarta.persistence.criteria.Predicate;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.http.HttpStatus;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/api/findings")
public class FindingController {

    private static final Map<String, String> SORTABLE = Map.of(
            "severity", "severityRank", "dueDate", "dueDate", "firstSeenAt", "firstSeenAt",
            "lastSeenAt", "lastSeenAt", "title", "title", "scanner", "scanner");

    private final FindingRepository findings;
    private final Catalog catalog;

    public FindingController(FindingRepository findings, Catalog catalog) {
        this.findings = findings;
        this.catalog = catalog;
    }

    @GetMapping
    @Transactional(readOnly = true)
    public PageView<FindingView> search(
            @RequestParam(required = false) List<Severity> severity,
            @RequestParam(required = false) List<SlaStatus> sla,
            @RequestParam(required = false) List<ScannerType> scanner,
            @RequestParam(required = false) List<Category> category,
            @RequestParam(required = false) List<UUID> componentId,
            @RequestParam(required = false) UUID systemId,
            @RequestParam(required = false) List<ComponentType> componentType,
            @RequestParam(required = false) UUID scanId,
            @RequestParam(defaultValue = "OPEN") String status,
            @RequestParam(required = false) String q,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "25") int size,
            @RequestParam(defaultValue = "dueDate") String sort,
            @RequestParam(defaultValue = "asc") String dir) {
        UUID tenant = CurrentUser.get().tenantId();
        Catalog.Snapshot snap = catalog.load(tenant);
        Instant now = Instant.now();

        List<UUID> scopedComponents = scope(snap, componentId, systemId, componentType);
        Specification<Finding> spec = (root, query, cb) -> {
            List<Predicate> p = new ArrayList<>();
            p.add(cb.equal(root.get("tenantId"), tenant));
            if (!"ALL".equalsIgnoreCase(status)) {
                p.add(cb.equal(root.get("status"), FindingStatus.valueOf(status.toUpperCase(Locale.ROOT))));
            }
            if (severity != null && !severity.isEmpty()) {
                p.add(root.get("severity").in(severity));
            }
            if (scanner != null && !scanner.isEmpty()) {
                p.add(root.get("scanner").in(scanner));
            }
            if (category != null && !category.isEmpty()) {
                p.add(root.get("category").in(category));
            }
            if (scopedComponents != null) {
                p.add(scopedComponents.isEmpty() ? cb.disjunction() : root.get("componentId").in(scopedComponents));
            }
            if (scanId != null) {
                p.add(cb.equal(root.get("lastScanId"), scanId));
            }
            if (sla != null && !sla.isEmpty()) {
                Instant riskEdge = now.plus(SlaStatus.AT_RISK_WINDOW);
                List<Predicate> any = new ArrayList<>();
                for (SlaStatus s : sla) {
                    switch (s) {
                        case BREACHED -> any.add(cb.lessThan(root.get("dueDate"), now));
                        case AT_RISK -> any.add(cb.between(root.get("dueDate"), now, riskEdge));
                        case ON_TRACK -> any.add(cb.greaterThan(root.get("dueDate"), riskEdge));
                        case NONE -> { }
                    }
                }
                p.add(cb.equal(root.get("status"), FindingStatus.OPEN));
                if (!any.isEmpty()) {
                    p.add(cb.or(any.toArray(Predicate[]::new)));
                }
            }
            if (q != null && !q.isBlank()) {
                String like = "%" + q.trim().toLowerCase(Locale.ROOT).replace("%", "\\%").replace("_", "\\_") + "%";
                p.add(cb.or(
                        cb.like(cb.lower(root.get("title")), like, '\\'),
                        cb.like(cb.lower(root.get("ruleId")), like, '\\'),
                        cb.like(cb.lower(cb.coalesce(root.get("packageName"), "")), like, '\\'),
                        cb.like(cb.lower(cb.coalesce(root.get("filePath"), "")), like, '\\')));
            }
            return cb.and(p.toArray(Predicate[]::new));
        };

        String sortField = SORTABLE.getOrDefault(sort, "dueDate");
        Sort.Direction direction = "desc".equalsIgnoreCase(dir) ? Sort.Direction.DESC : Sort.Direction.ASC;
        Sort order = Sort.by(direction, sortField).and(Sort.by("id"));
        int pageSize = Math.min(Math.max(size, 1), 200);
        Page<Finding> result = findings.findAll(spec, PageRequest.of(Math.max(page, 0), pageSize, order));

        Map<String, Long> facets = new LinkedHashMap<>();
        facets.put("total", result.getTotalElements());
        return new PageView<>(result.getContent().stream()
                .map(f -> FindingView.of(f, snap.components().get(f.getComponentId()), snap.systemOf(f.getComponentId()), now))
                .toList(), result.getTotalElements(), result.getNumber(), pageSize, facets);
    }

    @GetMapping("/{id}")
    @Transactional(readOnly = true)
    public FindingView get(@PathVariable UUID id) {
        UUID tenant = CurrentUser.get().tenantId();
        Finding f = findings.findByIdAndTenantId(id, tenant)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Finding not found"));
        Catalog.Snapshot snap = catalog.load(tenant);
        return FindingView.of(f, snap.components().get(f.getComponentId()), snap.systemOf(f.getComponentId()), Instant.now());
    }

    /** Resolves the component filter set; null means "no component restriction". */
    private static List<UUID> scope(Catalog.Snapshot snap, List<UUID> componentIds, UUID systemId,
                                    List<ComponentType> types) {
        if ((componentIds == null || componentIds.isEmpty()) && systemId == null && (types == null || types.isEmpty())) {
            return null;
        }
        return snap.components().values().stream()
                .filter(c -> componentIds == null || componentIds.isEmpty() || componentIds.contains(c.getId()))
                .filter(c -> systemId == null || systemId.equals(c.getSystemId()))
                .filter(c -> types == null || types.isEmpty() || types.contains(c.getComponentType()))
                .map(Component::getId)
                .toList();
    }
}
