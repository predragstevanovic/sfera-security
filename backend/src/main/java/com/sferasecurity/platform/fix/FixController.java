package com.sferasecurity.platform.fix;

import com.sferasecurity.platform.api.AuditService;
import com.sferasecurity.platform.api.Catalog;
import com.sferasecurity.platform.api.Dtos.FindingView;
import com.sferasecurity.platform.domain.Component;
import com.sferasecurity.platform.domain.Finding;
import com.sferasecurity.platform.domain.Types.FindingStatus;
import com.sferasecurity.platform.domain.Types.Workflow;
import com.sferasecurity.platform.remediation.RemediationService;
import com.sferasecurity.platform.repo.ComponentRepository;
import com.sferasecurity.platform.repo.FindingRepository;
import com.sferasecurity.platform.security.CurrentUser;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/**
 * "Fix vulnerability": {@code GET} returns the fix plan (patch or guidance),
 * {@code POST} starts the fix, either by opening a pull request or by marking it as being
 * fixed manually. Both move the finding to In progress; only a re-scan resolves it.
 */
@RestController
@RequestMapping("/api/findings/{id}/fix")
public class FixController {

    public record FixResponse(FixPlan.ApplyResult result, FindingView finding) {
    }

    private final FindingRepository findings;
    private final ComponentRepository components;
    private final FixService fixes;
    private final RemediationService remediation;
    private final AuditService audit;
    private final Catalog catalog;
    private final TransactionTemplate tx;

    public FixController(FindingRepository findings, ComponentRepository components, FixService fixes,
                         RemediationService remediation, AuditService audit, Catalog catalog, TransactionTemplate tx) {
        this.findings = findings;
        this.components = components;
        this.fixes = fixes;
        this.remediation = remediation;
        this.audit = audit;
        this.catalog = catalog;
        this.tx = tx;
    }

    /** No transaction here on purpose: building the plan may fetch the manifest over the network. */
    @GetMapping
    public FixPlan plan(@PathVariable UUID id) {
        CurrentUser user = CurrentUser.get();
        Finding f = load(id, user);
        return fixes.plan(f, component(f, user));
    }

    @PostMapping
    public FixResponse apply(@PathVariable UUID id, @RequestBody FixPlan.ApplyRequest req) {
        CurrentUser user = CurrentUser.get();
        user.requireWrite();
        Finding f = load(id, user);
        if (f.getStatus() != FindingStatus.OPEN) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Only open findings can be fixed");
        }
        FixPlan.Mode mode = req == null || req.mode() == null ? FixPlan.Mode.MANUAL : req.mode();
        FixPlan.ApplyResult result = mode == FixPlan.Mode.PULL_REQUEST
                ? fixes.openPullRequest(f, component(f, user))
                : new FixPlan.ApplyResult(FixPlan.Mode.MANUAL, null, null, List.of(id));

        FindingView view = tx.execute(s -> {
            List<UUID> ids = new ArrayList<>(result.coveredFindings() == null ? List.of() : result.coveredFindings());
            if (!ids.contains(id)) {
                ids.add(id);
            }
            Finding main = null;
            for (UUID fid : ids) {
                Finding fresh = findings.findByIdAndTenantId(fid, user.tenantId()).orElse(null);
                if (fresh == null || fresh.getStatus() != FindingStatus.OPEN) {
                    continue;
                }
                Workflow before = fresh.getWorkflow();
                if (before == Workflow.TRIAGE || before == Workflow.CONFIRMED) {
                    fresh.setWorkflow(Workflow.IN_PROGRESS);
                }
                if (fresh.getAssigneeId() == null) {
                    fresh.setAssigneeId(user.userId());
                }
                String text = mode == FixPlan.Mode.PULL_REQUEST
                        ? "Fix pull request opened: " + result.pullRequestUrl()
                        : "Fix started manually (patch / remediation steps taken by " + user.email() + ")";
                if (before != fresh.getWorkflow()) {
                    text += " · workflow " + before + " → " + fresh.getWorkflow();
                }
                remediation.event(user.tenantId(), fresh.getId(), user.email(), text);
                Finding saved = findings.save(fresh);
                if (fid.equals(id)) {
                    main = saved;
                }
            }
            audit.record(user, mode == FixPlan.Mode.PULL_REQUEST ? "FIX_PR_OPENED" : "FIX_STARTED", "FINDING", id,
                    f.getRuleId() + " · " + ids.size() + " finding(s)"
                            + (result.pullRequestUrl() == null ? "" : " · " + result.pullRequestUrl()));
            return FindingView.of(main == null ? load(id, user) : main, catalog.load(user.tenantId()), Instant.now());
        });
        return new FixResponse(result, view);
    }

    private Finding load(UUID id, CurrentUser user) {
        return findings.findByIdAndTenantId(id, user.tenantId())
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Finding not found"));
    }

    private Component component(Finding f, CurrentUser user) {
        return components.findByIdAndTenantId(f.getComponentId(), user.tenantId())
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Component not found"));
    }
}
