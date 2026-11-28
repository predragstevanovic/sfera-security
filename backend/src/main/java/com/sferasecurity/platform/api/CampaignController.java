package com.sferasecurity.platform.api;

import com.sferasecurity.platform.api.Dtos.SeverityCounts;
import com.sferasecurity.platform.domain.Campaign;
import com.sferasecurity.platform.domain.Finding;
import com.sferasecurity.platform.domain.Types.CampaignStatus;
import com.sferasecurity.platform.domain.Types.FindingStatus;
import com.sferasecurity.platform.repo.CampaignRepository;
import com.sferasecurity.platform.repo.FindingRepository;
import com.sferasecurity.platform.security.CurrentUser;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.List;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/** Remediation campaigns ("Q1 Log4j clean-up"): a batch of findings with an owner, target date and progress. */
@RestController
@RequestMapping("/api/campaigns")
public class CampaignController {

    public record CampaignRequest(@NotBlank @Size(max = 160) String name, @Size(max = 1000) String description,
                                  @Size(max = 160) String owner, LocalDate targetDate, CampaignStatus status) {
    }

    public record CampaignView(UUID id, String name, String description, String owner, Instant targetDate,
                               CampaignStatus status, Instant createdAt, int total, int done, int open,
                               int exceptions, int progressPct, boolean overdue, SeverityCounts openBySeverity) {
    }

    private final CampaignRepository campaigns;
    private final FindingRepository findings;
    private final AuditService audit;

    public CampaignController(CampaignRepository campaigns, FindingRepository findings, AuditService audit) {
        this.campaigns = campaigns;
        this.findings = findings;
        this.audit = audit;
    }

    @GetMapping
    @Transactional(readOnly = true)
    public List<CampaignView> list() {
        UUID tenant = CurrentUser.get().tenantId();
        return campaigns.findByTenantIdOrderByCreatedAtDesc(tenant).stream().map(c -> view(c, tenant)).toList();
    }

    @GetMapping("/{id}")
    @Transactional(readOnly = true)
    public CampaignView get(@PathVariable UUID id) {
        CurrentUser user = CurrentUser.get();
        return view(load(id, user), user.tenantId());
    }

    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    @Transactional
    public CampaignView create(@Valid @RequestBody CampaignRequest req) {
        CurrentUser user = CurrentUser.get();
        user.requireWrite();
        Campaign c = campaigns.save(new Campaign(user.tenantId(), req.name().trim(), req.description(), req.owner(),
                instant(req.targetDate())));
        audit.record(user, "CAMPAIGN_CREATED", "CAMPAIGN", c.getId(), c.getName());
        return view(c, user.tenantId());
    }

    @PutMapping("/{id}")
    @Transactional
    public CampaignView update(@PathVariable UUID id, @Valid @RequestBody CampaignRequest req) {
        CurrentUser user = CurrentUser.get();
        user.requireWrite();
        Campaign c = load(id, user);
        c.update(req.name().trim(), req.description(), req.owner(), instant(req.targetDate()), req.status());
        audit.record(user, "CAMPAIGN_UPDATED", "CAMPAIGN", c.getId(), c.getName() + " · " + c.getStatus());
        return view(c, user.tenantId());
    }

    /** Deleting a campaign never deletes findings; they just leave the campaign. */
    @DeleteMapping("/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @Transactional
    public void delete(@PathVariable UUID id) {
        CurrentUser user = CurrentUser.get();
        user.requireAdmin();
        Campaign c = load(id, user);
        List<Finding> members = findings.findByTenantIdAndCampaignId(user.tenantId(), c.getId());
        members.forEach(f -> f.setCampaignId(null));
        findings.saveAll(members);
        campaigns.delete(c);
        audit.record(user, "CAMPAIGN_DELETED", "CAMPAIGN", c.getId(), c.getName());
    }

    private CampaignView view(Campaign c, UUID tenant) {
        List<Finding> fs = findings.findByTenantIdAndCampaignId(tenant, c.getId());
        List<Finding> open = fs.stream().filter(f -> f.getStatus() == FindingStatus.OPEN).toList();
        int done = (int) fs.stream().filter(f -> f.getStatus() == FindingStatus.RESOLVED).count();
        int exceptions = fs.size() - done - open.size();
        int pct = fs.isEmpty() ? 0 : (int) Math.round(100.0 * (done + exceptions) / fs.size());
        boolean overdue = c.getStatus() == CampaignStatus.ACTIVE && c.getTargetDate() != null
                && c.getTargetDate().isBefore(Instant.now()) && !open.isEmpty();
        return new CampaignView(c.getId(), c.getName(), c.getDescription(), c.getOwner(), c.getTargetDate(),
                c.getStatus(), c.getCreatedAt(), fs.size(), done, open.size(), exceptions, pct, overdue,
                SeverityCounts.of(open));
    }

    private Campaign load(UUID id, CurrentUser user) {
        return campaigns.findByIdAndTenantId(id, user.tenantId())
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Campaign not found"));
    }

    private static Instant instant(LocalDate d) {
        return d == null ? null : d.atTime(23, 59).toInstant(ZoneOffset.UTC);
    }
}
