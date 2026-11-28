package com.sferasecurity.platform.api;

import com.sferasecurity.platform.api.Dtos.SeverityCounts;
import com.sferasecurity.platform.api.Dtos.SystemRequest;
import com.sferasecurity.platform.api.Dtos.SystemView;
import com.sferasecurity.platform.domain.Component;
import com.sferasecurity.platform.domain.Finding;
import com.sferasecurity.platform.domain.SecuritySystem;
import com.sferasecurity.platform.domain.Types.FindingStatus;
import com.sferasecurity.platform.domain.Types.SlaStatus;
import com.sferasecurity.platform.repo.ComponentRepository;
import com.sferasecurity.platform.repo.FindingRepository;
import com.sferasecurity.platform.repo.SystemRepository;
import com.sferasecurity.platform.security.CurrentUser;
import jakarta.validation.Valid;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Collectors;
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

@RestController
@RequestMapping("/api/systems")
public class SystemController {

    private final SystemRepository systems;
    private final ComponentRepository components;
    private final FindingRepository findings;
    private final com.sferasecurity.platform.repo.TeamRepository teams;
    private final com.sferasecurity.platform.remediation.RemediationService remediation;

    public SystemController(SystemRepository systems, ComponentRepository components, FindingRepository findings,
                            com.sferasecurity.platform.repo.TeamRepository teams,
                            com.sferasecurity.platform.remediation.RemediationService remediation) {
        this.systems = systems;
        this.components = components;
        this.findings = findings;
        this.teams = teams;
        this.remediation = remediation;
    }

    @GetMapping
    @Transactional(readOnly = true)
    public List<SystemView> list() {
        UUID tenant = CurrentUser.get().tenantId();
        List<Component> all = components.findByTenantIdOrderByName(tenant);
        Map<UUID, List<Component>> bySystem = all.stream().collect(Collectors.groupingBy(Component::getSystemId));
        Map<UUID, UUID> systemOfComponent = all.stream()
                .collect(Collectors.toMap(Component::getId, Component::getSystemId));
        Map<UUID, List<Finding>> openBySystem = findings.findByTenantIdAndStatus(tenant, FindingStatus.OPEN).stream()
                .filter(f -> systemOfComponent.containsKey(f.getComponentId()))
                .collect(Collectors.groupingBy(f -> systemOfComponent.get(f.getComponentId())));
        return systems.findByTenantIdOrderByName(tenant).stream()
                .map(s -> view(s, bySystem.getOrDefault(s.getId(), List.of()).size(),
                        openBySystem.getOrDefault(s.getId(), List.of())))
                .toList();
    }

    @GetMapping("/{id}")
    @Transactional(readOnly = true)
    public SystemView get(@PathVariable UUID id) {
        UUID tenant = CurrentUser.get().tenantId();
        SecuritySystem s = load(id, tenant);
        List<Component> comps = components.findByTenantIdAndSystemIdOrderByName(tenant, id);
        List<Finding> open = comps.isEmpty() ? List.of() : findings.findByTenantIdAndComponentIdInAndStatus(
                tenant, comps.stream().map(Component::getId).toList(), FindingStatus.OPEN);
        return view(s, comps.size(), open);
    }

    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    @Transactional
    public SystemView create(@Valid @RequestBody SystemRequest req) {
        CurrentUser user = CurrentUser.get();
        user.requireWrite();
        SecuritySystem s = new SecuritySystem(user.tenantId(), req.name().trim(), req.description(),
                req.owner(), req.businessCriticality());
        s.setTeamId(teamOf(req.teamId(), user.tenantId()));
        s = systems.save(s);
        return view(s, 0, List.of());
    }

    @PutMapping("/{id}")
    @Transactional
    public SystemView update(@PathVariable UUID id, @Valid @RequestBody SystemRequest req) {
        CurrentUser user = CurrentUser.get();
        user.requireWrite();
        SecuritySystem s = load(id, user.tenantId());
        s.update(req.name().trim(), req.description(), req.owner(), req.businessCriticality());
        s.setTeamId(teamOf(req.teamId(), user.tenantId()));
        systems.saveAndFlush(s);
        remediation.recomputePriorities(user.tenantId());
        return get(id);
    }

    @DeleteMapping("/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @Transactional
    public void delete(@PathVariable UUID id) {
        CurrentUser user = CurrentUser.get();
        user.requireAdmin();
        systems.delete(load(id, user.tenantId()));
    }

    private UUID teamOf(UUID teamId, UUID tenant) {
        if (teamId == null) {
            return null;
        }
        return teams.findByIdAndTenantId(teamId, tenant)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.BAD_REQUEST, "Unknown team")).getId();
    }

    private SecuritySystem load(UUID id, UUID tenant) {
        return systems.findByIdAndTenantId(id, tenant)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "System not found"));
    }

    static SystemView view(SecuritySystem s, int componentCount, List<Finding> open) {
        Instant now = Instant.now();
        SeverityCounts counts = SeverityCounts.of(open);
        long breached = open.stream()
                .filter(f -> SlaStatus.of(f.getStatus(), f.getDueDate(), now) == SlaStatus.BREACHED).count();
        return new SystemView(s.getId(), s.getName(), s.getDescription(), s.getOwner(), s.getBusinessCriticality(),
                s.getTeamId(),
                s.getCreatedAt(), componentCount, counts, breached, riskScore(counts, breached));
    }

    /** 0–100 posture risk: weighted open findings plus a heavy penalty for SLA breaches. */
    static int riskScore(SeverityCounts c, long breached) {
        double raw = c.critical() * 10 + c.high() * 5 + c.medium() * 2 + c.low() * 0.5 + breached * 6;
        return (int) Math.round(100 * (1 - Math.exp(-raw / 120)));
    }
}
