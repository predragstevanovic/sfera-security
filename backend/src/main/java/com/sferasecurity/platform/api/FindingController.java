package com.sferasecurity.platform.api;

import com.sferasecurity.platform.api.Dtos.FindingView;
import com.sferasecurity.platform.api.Dtos.PageView;
import com.sferasecurity.platform.domain.Component;
import com.sferasecurity.platform.domain.Finding;
import com.sferasecurity.platform.domain.FindingActivity;
import com.sferasecurity.platform.domain.Types.ActivityKind;
import com.sferasecurity.platform.domain.Types.Category;
import com.sferasecurity.platform.domain.Types.ComponentType;
import com.sferasecurity.platform.domain.Types.FindingStatus;
import com.sferasecurity.platform.domain.Types.Priority;
import com.sferasecurity.platform.domain.Types.ScannerType;
import com.sferasecurity.platform.domain.Types.Severity;
import com.sferasecurity.platform.domain.Types.SlaStatus;
import com.sferasecurity.platform.domain.Types.WebhookEvent;
import com.sferasecurity.platform.domain.Types.Workflow;
import com.sferasecurity.platform.remediation.NotificationService;
import com.sferasecurity.platform.remediation.RemediationService;
import com.sferasecurity.platform.repo.ActivityRepository;
import com.sferasecurity.platform.repo.CampaignRepository;
import com.sferasecurity.platform.repo.FindingRepository;
import com.sferasecurity.platform.repo.MembershipRepository;
import com.sferasecurity.platform.repo.TeamRepository;
import com.sferasecurity.platform.security.CurrentUser;
import jakarta.persistence.criteria.Predicate;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/**
 * Findings: search, export and the full remediation workflow (assignment, workflow state,
 * risk acceptance, false positives, deadline extension, comments, bulk actions).
 */
@RestController
@RequestMapping("/api/findings")
public class FindingController {

    private static final Map<String, String> SORTABLE = Map.of(
            "priority", "priorityScore", "severity", "severityRank", "dueDate", "dueDate",
            "firstSeenAt", "firstSeenAt", "lastSeenAt", "lastSeenAt", "title", "title", "scanner", "scanner");
    private static final int MAX_EXCEPTION_DAYS = 365;

    /** All filters of the findings list; bound from query parameters. */
    public record Filter(List<Severity> severity, List<SlaStatus> sla, List<ScannerType> scanner,
                         List<Category> category, List<UUID> componentId, UUID systemId,
                         List<ComponentType> componentType, UUID scanId, String status, String q,
                         List<Priority> priority, Boolean kev, List<Workflow> workflow, String assignee,
                         UUID campaignId, UUID teamId) {
    }

    public record Update(String assigneeId, String teamId, Workflow workflow, String campaignId) {
    }

    public record ReasonRequest(@NotBlank @Size(max = 1000) String reason) {
    }

    public record RiskAcceptance(@NotBlank @Size(max = 1000) String reason, @NotNull LocalDate expiresOn) {
    }

    public record DueDateChange(@NotNull LocalDate dueOn, @NotBlank @Size(max = 500) String reason) {
    }

    public record CommentRequest(@NotBlank @Size(max = 4000) String body) {
    }

    public record ActivityView(UUID id, String authorEmail, ActivityKind kind, String body, Instant createdAt) {
    }

    public enum BulkAction { ASSIGN, WORKFLOW, CAMPAIGN, ACCEPT_RISK, FALSE_POSITIVE, REOPEN }

    public record BulkRequest(@NotEmpty @Size(max = 500) List<UUID> ids, @NotNull BulkAction action,
                              String assigneeId, Workflow workflow, String campaignId,
                              @Size(max = 1000) String reason, LocalDate expiresOn) {
    }

    public record BulkResult(int updated, int skipped) {
    }

    private final FindingRepository findings;
    private final ActivityRepository activity;
    private final MembershipRepository memberships;
    private final TeamRepository teams;
    private final CampaignRepository campaigns;
    private final Catalog catalog;
    private final RemediationService remediation;
    private final NotificationService notifications;
    private final AuditService audit;

    public FindingController(FindingRepository findings, ActivityRepository activity, MembershipRepository memberships,
                             TeamRepository teams, CampaignRepository campaigns, Catalog catalog,
                             RemediationService remediation, NotificationService notifications, AuditService audit) {
        this.findings = findings;
        this.activity = activity;
        this.memberships = memberships;
        this.teams = teams;
        this.campaigns = campaigns;
        this.catalog = catalog;
        this.remediation = remediation;
        this.notifications = notifications;
        this.audit = audit;
    }

    // ── Search & export ─────────────────────────────────────────────────────

    @GetMapping
    @Transactional(readOnly = true)
    public PageView<FindingView> search(@ModelAttribute Filter filter,
                                        @RequestParam(defaultValue = "0") int page,
                                        @RequestParam(defaultValue = "25") int size,
                                        @RequestParam(defaultValue = "priority") String sort,
                                        @RequestParam(defaultValue = "desc") String dir) {
        CurrentUser user = CurrentUser.get();
        Catalog.Snapshot snap = catalog.load(user.tenantId());
        Instant now = Instant.now();
        int pageSize = Math.min(Math.max(size, 1), 200);
        Page<Finding> result = findings.findAll(spec(filter, user, snap, now),
                PageRequest.of(Math.max(page, 0), pageSize, order(sort, dir)));
        return new PageView<>(result.getContent().stream().map(f -> FindingView.of(f, snap, now)).toList(),
                result.getTotalElements(), result.getNumber(), pageSize, Map.of("total", result.getTotalElements()));
    }

    /** CSV export of the current filter (max 50 000 rows), for tickets, spreadsheets and auditors. */
    @GetMapping("/export.csv")
    @Transactional(readOnly = true)
    public ResponseEntity<byte[]> export(@ModelAttribute Filter filter,
                                         @RequestParam(defaultValue = "priority") String sort,
                                         @RequestParam(defaultValue = "desc") String dir) {
        CurrentUser user = CurrentUser.get();
        Catalog.Snapshot snap = catalog.load(user.tenantId());
        Instant now = Instant.now();
        List<Finding> rows = findings.findAll(spec(filter, user, snap, now), PageRequest.of(0, 50_000, order(sort, dir)))
                .getContent();
        StringBuilder csv = new StringBuilder("priority,score,severity,kev,epss,status,workflow,sla,due_date,title,rule,"
                + "package,installed,fixed_in,file,line,component,system,scanner,category,assignee,team,campaign,first_seen,last_seen\n");
        for (Finding f : rows) {
            FindingView v = FindingView.of(f, snap, now);
            csv.append(String.join(",", List.of(v.priority().name(), String.valueOf(v.priorityScore()), v.severity().name(),
                    String.valueOf(v.kev()), v.epss() == null ? "" : String.format(Locale.ROOT, "%.4f", v.epss()),
                    v.status().name(), v.workflow().name(), v.slaStatus().name(), v.dueDate().toString(),
                    cell(v.title()), cell(v.ruleId()), cell(v.packageName()), cell(v.installedVersion()),
                    cell(v.fixedVersion()), cell(v.filePath()), v.lineNumber() == null ? "" : v.lineNumber().toString(),
                    cell(v.componentName()), cell(v.systemName()), v.scanner().name(),
                    v.category() == null ? "" : v.category().name(), cell(v.assigneeName()), cell(v.teamName()),
                    cell(v.campaignName()), v.firstSeenAt().toString(), v.lastSeenAt().toString()))).append('\n');
        }
        audit.record(user, "FINDINGS_EXPORTED", "FINDING", null, rows.size() + " rows as CSV");
        return ResponseEntity.ok()
                .contentType(new MediaType("text", "csv", StandardCharsets.UTF_8))
                .header(HttpHeaders.CONTENT_DISPOSITION, ContentDisposition.attachment()
                        .filename("sfera-findings-" + LocalDate.now() + ".csv").build().toString())
                .body(("﻿" + csv).getBytes(StandardCharsets.UTF_8));
    }

    @GetMapping("/{id}")
    @Transactional(readOnly = true)
    public FindingView get(@PathVariable UUID id) {
        CurrentUser user = CurrentUser.get();
        return FindingView.of(load(id, user), catalog.load(user.tenantId()), Instant.now());
    }

    // ── Workflow ────────────────────────────────────────────────────────────

    /** Partial update: assignee, team, workflow state, campaign. Empty string clears a reference. */
    @PatchMapping("/{id}")
    @Transactional
    public FindingView update(@PathVariable UUID id, @RequestBody Update req) {
        CurrentUser user = CurrentUser.get();
        user.requireWrite();
        Finding f = load(id, user);
        apply(f, user, req.assigneeId(), req.teamId(), req.workflow(), req.campaignId());
        return FindingView.of(findings.save(f), catalog.load(user.tenantId()), Instant.now());
    }

    /** Admin-approved, time-boxed risk acceptance; it lapses automatically and the finding reopens. */
    @PostMapping("/{id}/accept-risk")
    @Transactional
    public FindingView acceptRisk(@PathVariable UUID id, @Valid @RequestBody RiskAcceptance req) {
        CurrentUser user = CurrentUser.get();
        user.requireAdmin();
        Finding f = load(id, user);
        acceptRisk(f, user, req.reason(), req.expiresOn());
        return FindingView.of(findings.save(f), catalog.load(user.tenantId()), Instant.now());
    }

    @PostMapping("/{id}/false-positive")
    @Transactional
    public FindingView falsePositive(@PathVariable UUID id, @Valid @RequestBody ReasonRequest req) {
        CurrentUser user = CurrentUser.get();
        user.requireWrite();
        Finding f = load(id, user);
        markFalsePositive(f, user, req.reason());
        return FindingView.of(findings.save(f), catalog.load(user.tenantId()), Instant.now());
    }

    @PostMapping("/{id}/reopen")
    @Transactional
    public FindingView reopen(@PathVariable UUID id, @Valid @RequestBody ReasonRequest req) {
        CurrentUser user = CurrentUser.get();
        user.requireWrite();
        Finding f = load(id, user);
        reinstate(f, user, req.reason());
        return FindingView.of(findings.save(f), catalog.load(user.tenantId()), Instant.now());
    }

    /** Deadline extension (or tightening) with a mandatory justification; admin only and audited. */
    @PutMapping("/{id}/due-date")
    @Transactional
    public FindingView changeDueDate(@PathVariable UUID id, @Valid @RequestBody DueDateChange req) {
        CurrentUser user = CurrentUser.get();
        user.requireAdmin();
        Finding f = load(id, user);
        if (f.getStatus() != FindingStatus.OPEN) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Only open findings have an SLA deadline");
        }
        Instant newDue = req.dueOn().atTime(23, 59).toInstant(java.time.ZoneOffset.UTC);
        if (newDue.isBefore(Instant.now()) || newDue.isAfter(f.getFirstSeenAt().plus(Duration.ofDays(730)))) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Pick a future date within 2 years of first detection");
        }
        String from = f.getDueDate().toString().substring(0, 10);
        f.extendDueDate(newDue, req.reason());
        remediation.recomputeOne(f);
        remediation.event(user.tenantId(), f.getId(), user.email(),
                "SLA deadline changed " + from + " → " + req.dueOn() + ": " + req.reason());
        audit.record(user, "SLA_DEADLINE_CHANGED", "FINDING", f.getId(), f.getRuleId() + " → " + req.dueOn() + " · " + req.reason());
        return FindingView.of(findings.save(f), catalog.load(user.tenantId()), Instant.now());
    }

    // ── Comments & timeline ────────────────────────────────────────────────

    @GetMapping("/{id}/activity")
    @Transactional(readOnly = true)
    public List<ActivityView> activity(@PathVariable UUID id) {
        CurrentUser user = CurrentUser.get();
        load(id, user);
        return activity.findByTenantIdAndFindingIdOrderByCreatedAtAsc(user.tenantId(), id).stream()
                .map(a -> new ActivityView(a.getId(), a.getAuthorEmail(), a.getKind(), a.getBody(), a.getCreatedAt()))
                .toList();
    }

    @PostMapping("/{id}/comments")
    @ResponseStatus(HttpStatus.CREATED)
    @Transactional
    public ActivityView comment(@PathVariable UUID id, @Valid @RequestBody CommentRequest req) {
        CurrentUser user = CurrentUser.get();
        user.requireWrite();
        load(id, user);
        FindingActivity a = activity.save(new FindingActivity(user.tenantId(), id, user.email(), ActivityKind.COMMENT,
                req.body().trim()));
        return new ActivityView(a.getId(), a.getAuthorEmail(), a.getKind(), a.getBody(), a.getCreatedAt());
    }

    @DeleteMapping("/{id}/comments/{commentId}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @Transactional
    public void deleteComment(@PathVariable UUID id, @PathVariable UUID commentId) {
        CurrentUser user = CurrentUser.get();
        FindingActivity a = activity.findByIdAndTenantId(commentId, user.tenantId())
                .filter(x -> x.getFindingId().equals(id) && x.getKind() == ActivityKind.COMMENT)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Comment not found"));
        boolean own = user.email() != null && user.email().equalsIgnoreCase(a.getAuthorEmail());
        if (!own) {
            user.requireAdmin();
        }
        activity.delete(a);
    }

    // ── Bulk ────────────────────────────────────────────────────────────────

    @PostMapping("/bulk")
    @Transactional
    public BulkResult bulk(@Valid @RequestBody BulkRequest req) {
        CurrentUser user = CurrentUser.get();
        user.requireWrite();
        if (req.action() == BulkAction.ACCEPT_RISK) {
            user.requireAdmin();
        }
        List<Finding> list = findings.findByTenantIdAndIdIn(user.tenantId(), req.ids());
        int updated = 0;
        int skipped = req.ids().size() - list.size();
        for (Finding f : list) {
            try {
                switch (req.action()) {
                    case ASSIGN -> apply(f, user, req.assigneeId(), null, null, null);
                    case WORKFLOW -> apply(f, user, null, null, req.workflow(), null);
                    case CAMPAIGN -> apply(f, user, null, null, null, req.campaignId() == null ? "" : req.campaignId());
                    case ACCEPT_RISK -> acceptRisk(f, user, req.reason(), req.expiresOn());
                    case FALSE_POSITIVE -> markFalsePositive(f, user, req.reason());
                    case REOPEN -> reinstate(f, user, req.reason() == null ? "Reopened in bulk" : req.reason());
                }
                updated++;
            } catch (ResponseStatusException e) {
                skipped++;
            }
        }
        findings.saveAll(list);
        audit.record(user, "FINDINGS_BULK_" + req.action(), "FINDING", null, updated + " updated, " + skipped + " skipped");
        return new BulkResult(updated, skipped);
    }

    // ── internals ───────────────────────────────────────────────────────────

    private void apply(Finding f, CurrentUser user, String assigneeId, String teamId, Workflow workflow, String campaignId) {
        List<String> changes = new ArrayList<>();
        if (assigneeId != null) {
            UUID target = assigneeId.isBlank() ? null : UUID.fromString(assigneeId);
            if (target != null && memberships.findOne(target, user.tenantId()).isEmpty()) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Assignee is not a member of this organization");
            }
            f.setAssigneeId(target);
            changes.add(target == null ? "unassigned"
                    : "assigned to " + memberships.findOne(target, user.tenantId()).get().getUser().getFullName());
        }
        if (teamId != null) {
            UUID target = teamId.isBlank() ? null : UUID.fromString(teamId);
            if (target != null && teams.findByIdAndTenantId(target, user.tenantId()).isEmpty()) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Unknown team");
            }
            f.setTeamId(target);
            changes.add(target == null ? "team cleared" : "team set to " + teams.findById(target).get().getName());
        }
        if (workflow != null && workflow != f.getWorkflow()) {
            if (f.getStatus() != FindingStatus.OPEN) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Workflow applies to open findings only");
            }
            changes.add("workflow " + f.getWorkflow() + " → " + workflow);
            f.setWorkflow(workflow);
        }
        if (campaignId != null) {
            UUID target = campaignId.isBlank() ? null : UUID.fromString(campaignId);
            if (target != null && campaigns.findByIdAndTenantId(target, user.tenantId()).isEmpty()) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Unknown campaign");
            }
            f.setCampaignId(target);
            changes.add(target == null ? "removed from campaign" : "added to campaign " + campaigns.findById(target).get().getName());
        }
        if (!changes.isEmpty()) {
            remediation.event(user.tenantId(), f.getId(), user.email(), capitalize(String.join(", ", changes)));
        }
    }

    private void acceptRisk(Finding f, CurrentUser user, String reason, LocalDate expiresOn) {
        if (reason == null || reason.isBlank() || expiresOn == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "A justification and an expiry date are required");
        }
        if (f.getStatus() == FindingStatus.RESOLVED) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Finding is already resolved");
        }
        LocalDate today = LocalDate.now();
        if (!expiresOn.isAfter(today) || expiresOn.isAfter(today.plusDays(MAX_EXCEPTION_DAYS))) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Expiry must be within the next 365 days");
        }
        f.acceptRisk(reason.trim(), expiresOn.atTime(23, 59).toInstant(java.time.ZoneOffset.UTC), user.email());
        remediation.recomputeOne(f);
        remediation.event(user.tenantId(), f.getId(), user.email(), "Risk accepted until " + expiresOn + ": " + reason.trim());
        audit.record(user, "RISK_ACCEPTED", "FINDING", f.getId(), f.getRuleId() + " until " + expiresOn + " · " + reason.trim());
        notifications.publish(user.tenantId(), WebhookEvent.RISK_ACCEPTED,
                user.email() + " accepted risk for " + f.getRuleId() + " until " + expiresOn,
                Map.of("findingId", f.getId().toString(), "rule", f.getRuleId(), "severity", f.getSeverity().name(),
                        "reason", reason.trim(), "expiresOn", expiresOn.toString(), "approvedBy", user.email()));
    }

    private void markFalsePositive(Finding f, CurrentUser user, String reason) {
        if (reason == null || reason.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Explain why this is a false positive");
        }
        if (f.getStatus() == FindingStatus.RESOLVED) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Finding is already resolved");
        }
        f.markFalsePositive(reason.trim(), user.email());
        remediation.recomputeOne(f);
        remediation.event(user.tenantId(), f.getId(), user.email(), "Marked as false positive: " + reason.trim());
        audit.record(user, "FALSE_POSITIVE", "FINDING", f.getId(), f.getRuleId() + " · " + reason.trim());
    }

    private void reinstate(Finding f, CurrentUser user, String reason) {
        if (f.getStatus() != FindingStatus.ACCEPTED_RISK && f.getStatus() != FindingStatus.FALSE_POSITIVE) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Only exceptions can be reopened");
        }
        f.reinstate(reason);
        remediation.recomputeOne(f);
        remediation.event(user.tenantId(), f.getId(), user.email(), "Exception revoked, finding reopened: " + reason);
        audit.record(user, "EXCEPTION_REVOKED", "FINDING", f.getId(), f.getRuleId() + " · " + reason);
    }

    private Finding load(UUID id, CurrentUser user) {
        return findings.findByIdAndTenantId(id, user.tenantId())
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Finding not found"));
    }

    private static Sort order(String sort, String dir) {
        Sort.Direction direction = "asc".equalsIgnoreCase(dir) ? Sort.Direction.ASC : Sort.Direction.DESC;
        return Sort.by(direction, SORTABLE.getOrDefault(sort, "priorityScore")).and(Sort.by("dueDate")).and(Sort.by("id"));
    }

    private static Specification<Finding> spec(Filter fl, CurrentUser user, Catalog.Snapshot snap, Instant now) {
        List<UUID> scoped = scope(snap, fl.componentId(), fl.systemId(), fl.componentType(), fl.teamId());
        return (root, query, cb) -> {
            List<Predicate> p = new ArrayList<>();
            p.add(cb.equal(root.get("tenantId"), user.tenantId()));
            String status = fl.status() == null || fl.status().isBlank() ? "OPEN" : fl.status().toUpperCase(Locale.ROOT);
            if (status.equals("EXCEPTIONS")) {
                p.add(root.get("status").in(FindingStatus.ACCEPTED_RISK, FindingStatus.FALSE_POSITIVE));
            } else if (!status.equals("ALL")) {
                p.add(cb.equal(root.get("status"), FindingStatus.valueOf(status)));
            }
            if (notEmpty(fl.severity())) {
                p.add(root.get("severity").in(fl.severity()));
            }
            if (notEmpty(fl.scanner())) {
                p.add(root.get("scanner").in(fl.scanner()));
            }
            if (notEmpty(fl.category())) {
                p.add(root.get("category").in(fl.category()));
            }
            if (notEmpty(fl.priority())) {
                p.add(root.get("priority").in(fl.priority()));
            }
            if (notEmpty(fl.workflow())) {
                p.add(root.get("workflow").in(fl.workflow()));
            }
            if (Boolean.TRUE.equals(fl.kev())) {
                p.add(cb.isTrue(root.get("kev")));
            }
            if (fl.campaignId() != null) {
                p.add(cb.equal(root.get("campaignId"), fl.campaignId()));
            }
            if (fl.assignee() != null && !fl.assignee().isBlank()) {
                if (fl.assignee().equals("none")) {
                    p.add(cb.isNull(root.get("assigneeId")));
                } else {
                    UUID who = fl.assignee().equals("me") ? user.userId() : UUID.fromString(fl.assignee());
                    p.add(cb.equal(root.get("assigneeId"), who));
                }
            }
            if (scoped != null) {
                p.add(scoped.isEmpty() ? cb.disjunction() : root.get("componentId").in(scoped));
            }
            if (fl.scanId() != null) {
                p.add(cb.equal(root.get("lastScanId"), fl.scanId()));
            }
            if (notEmpty(fl.sla())) {
                Instant riskEdge = now.plus(SlaStatus.AT_RISK_WINDOW);
                List<Predicate> any = new ArrayList<>();
                for (SlaStatus s : fl.sla()) {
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
            if (fl.q() != null && !fl.q().isBlank()) {
                String like = "%" + fl.q().trim().toLowerCase(Locale.ROOT).replace("%", "\\%").replace("_", "\\_") + "%";
                p.add(cb.or(
                        cb.like(cb.lower(root.get("title")), like, '\\'),
                        cb.like(cb.lower(root.get("ruleId")), like, '\\'),
                        cb.like(cb.lower(cb.coalesce(root.get("packageName"), "")), like, '\\'),
                        cb.like(cb.lower(cb.coalesce(root.get("filePath"), "")), like, '\\')));
            }
            return cb.and(p.toArray(Predicate[]::new));
        };
    }

    /** Resolves component scoping filters; null means "no component restriction". */
    private static List<UUID> scope(Catalog.Snapshot snap, List<UUID> componentIds, UUID systemId,
                                    List<ComponentType> types, UUID teamId) {
        if (!notEmpty(componentIds) && systemId == null && !notEmpty(types) && teamId == null) {
            return null;
        }
        return snap.components().values().stream()
                .filter(c -> !notEmpty(componentIds) || componentIds.contains(c.getId()))
                .filter(c -> systemId == null || systemId.equals(c.getSystemId()))
                .filter(c -> !notEmpty(types) || types.contains(c.getComponentType()))
                .filter(c -> teamId == null || (snap.systems().get(c.getSystemId()) != null
                        && teamId.equals(snap.systems().get(c.getSystemId()).getTeamId())))
                .map(Component::getId)
                .toList();
    }

    private static boolean notEmpty(List<?> l) {
        return l != null && !l.isEmpty();
    }

    /** CSV cell with quoting; also defuses spreadsheet formula injection (=, +, -, @). */
    static String cell(String v) {
        if (v == null) {
            return "";
        }
        String s = v.replace("\r", " ").replace("\n", " ");
        if (!s.isEmpty() && "=+-@\t".indexOf(s.charAt(0)) >= 0) {
            s = "'" + s;
        }
        return "\"" + s.replace("\"", "\"\"") + "\"";
    }

    private static String capitalize(String s) {
        return s.isEmpty() ? s : Character.toUpperCase(s.charAt(0)) + s.substring(1);
    }
}
