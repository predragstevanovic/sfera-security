package com.sferasecurity.platform.api;

import com.sferasecurity.platform.domain.Campaign;
import com.sferasecurity.platform.domain.Component;
import com.sferasecurity.platform.domain.Team;
import com.sferasecurity.platform.repo.CampaignRepository;
import com.sferasecurity.platform.repo.MembershipRepository;
import com.sferasecurity.platform.repo.TeamRepository;
import com.sferasecurity.platform.domain.SecuritySystem;
import com.sferasecurity.platform.repo.ComponentRepository;
import com.sferasecurity.platform.repo.SystemRepository;
import java.util.Map;
import java.util.UUID;
import java.util.function.Function;
import java.util.stream.Collectors;
import org.springframework.stereotype.Service;

/** Loads a tenant's systems and components once per request, for joining names into views. */
@Service
public class Catalog {

    public record Snapshot(Map<UUID, SecuritySystem> systems, Map<UUID, Component> components,
                           Map<UUID, Team> teams, Map<UUID, Campaign> campaigns, Map<UUID, String> people) {
        public SecuritySystem systemOf(UUID componentId) {
            Component c = components.get(componentId);
            return c == null ? null : systems.get(c.getSystemId());
        }
    }

    private final SystemRepository systems;
    private final ComponentRepository components;
    private final TeamRepository teams;
    private final CampaignRepository campaigns;
    private final MembershipRepository memberships;

    public Catalog(SystemRepository systems, ComponentRepository components, TeamRepository teams,
                   CampaignRepository campaigns, MembershipRepository memberships) {
        this.systems = systems;
        this.components = components;
        this.teams = teams;
        this.campaigns = campaigns;
        this.memberships = memberships;
    }

    public Snapshot load(UUID tenantId) {
        return new Snapshot(
                systems.findByTenantIdOrderByName(tenantId).stream()
                        .collect(Collectors.toMap(SecuritySystem::getId, Function.identity())),
                components.findByTenantIdOrderByName(tenantId).stream()
                        .collect(Collectors.toMap(Component::getId, Function.identity())),
                teams.findByTenantIdOrderByName(tenantId).stream()
                        .collect(Collectors.toMap(Team::getId, Function.identity())),
                campaigns.findByTenantIdOrderByCreatedAtDesc(tenantId).stream()
                        .collect(Collectors.toMap(Campaign::getId, Function.identity())),
                memberships.findForTenant(tenantId).stream()
                        .collect(Collectors.toMap(m -> m.getUser().getId(), m -> m.getUser().getFullName(), (x, y) -> x)));
    }
}
