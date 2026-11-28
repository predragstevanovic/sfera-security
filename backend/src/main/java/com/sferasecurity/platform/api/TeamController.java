package com.sferasecurity.platform.api;

import com.sferasecurity.platform.domain.Finding;
import com.sferasecurity.platform.domain.SecuritySystem;
import com.sferasecurity.platform.domain.Team;
import com.sferasecurity.platform.domain.Types.FindingStatus;
import com.sferasecurity.platform.repo.FindingRepository;
import com.sferasecurity.platform.repo.SystemRepository;
import com.sferasecurity.platform.repo.TeamRepository;
import com.sferasecurity.platform.security.CurrentUser;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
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

/** Teams own systems; their open workload is derived from the findings of those systems. */
@RestController
@RequestMapping("/api/teams")
public class TeamController {

    public record TeamRequest(@NotBlank @Size(max = 120) String name, @Size(max = 500) String description) {
    }

    public record TeamView(UUID id, String name, String description, Instant createdAt, int systems,
                           long openFindings, long breached) {
    }

    private final TeamRepository teams;
    private final SystemRepository systems;
    private final FindingRepository findings;
    private final Catalog catalog;
    private final AuditService audit;

    public TeamController(TeamRepository teams, SystemRepository systems, FindingRepository findings, Catalog catalog,
                          AuditService audit) {
        this.teams = teams;
        this.systems = systems;
        this.findings = findings;
        this.catalog = catalog;
        this.audit = audit;
    }

    @GetMapping
    @Transactional(readOnly = true)
    public List<TeamView> list() {
        UUID tenant = CurrentUser.get().tenantId();
        Catalog.Snapshot snap = catalog.load(tenant);
        Instant now = Instant.now();
        Map<UUID, Long> systemsPerTeam = systems.findByTenantIdOrderByName(tenant).stream()
                .filter(s -> s.getTeamId() != null)
                .collect(Collectors.groupingBy(SecuritySystem::getTeamId, Collectors.counting()));
        Map<UUID, List<Finding>> openPerTeam = findings.findByTenantIdAndStatus(tenant, FindingStatus.OPEN).stream()
                .filter(f -> teamOf(f, snap) != null)
                .collect(Collectors.groupingBy(f -> teamOf(f, snap)));
        return teams.findByTenantIdOrderByName(tenant).stream().map(t -> {
            List<Finding> open = openPerTeam.getOrDefault(t.getId(), List.of());
            return new TeamView(t.getId(), t.getName(), t.getDescription(), t.getCreatedAt(),
                    systemsPerTeam.getOrDefault(t.getId(), 0L).intValue(), open.size(),
                    open.stream().filter(f -> f.getDueDate().isBefore(now)).count());
        }).toList();
    }

    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    @Transactional
    public TeamView create(@Valid @RequestBody TeamRequest req) {
        CurrentUser user = CurrentUser.get();
        user.requireAdmin();
        if (teams.existsByTenantIdAndNameIgnoreCase(user.tenantId(), req.name().trim())) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "A team with this name already exists");
        }
        Team t = teams.save(new Team(user.tenantId(), req.name().trim(), req.description()));
        audit.record(user, "TEAM_CREATED", "TEAM", t.getId(), t.getName());
        return new TeamView(t.getId(), t.getName(), t.getDescription(), t.getCreatedAt(), 0, 0, 0);
    }

    @PutMapping("/{id}")
    @Transactional
    public TeamView update(@PathVariable UUID id, @Valid @RequestBody TeamRequest req) {
        CurrentUser user = CurrentUser.get();
        user.requireAdmin();
        Team t = load(id, user);
        if (!t.getName().equalsIgnoreCase(req.name().trim())
                && teams.existsByTenantIdAndNameIgnoreCase(user.tenantId(), req.name().trim())) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "A team with this name already exists");
        }
        t.update(req.name().trim(), req.description());
        audit.record(user, "TEAM_UPDATED", "TEAM", t.getId(), t.getName());
        return list().stream().filter(v -> v.id().equals(id)).findFirst().orElseThrow();
    }

    /** Deleting a team keeps its systems and findings; they simply become unowned. */
    @DeleteMapping("/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @Transactional
    public void delete(@PathVariable UUID id) {
        CurrentUser user = CurrentUser.get();
        user.requireAdmin();
        Team t = load(id, user);
        teams.delete(t);
        audit.record(user, "TEAM_DELETED", "TEAM", t.getId(), t.getName());
    }

    private Team load(UUID id, CurrentUser user) {
        return teams.findByIdAndTenantId(id, user.tenantId())
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Team not found"));
    }

    private static UUID teamOf(Finding f, Catalog.Snapshot snap) {
        if (f.getTeamId() != null) {
            return f.getTeamId();
        }
        SecuritySystem s = snap.systemOf(f.getComponentId());
        return s == null ? null : s.getTeamId();
    }
}
