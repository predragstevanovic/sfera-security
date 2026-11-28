package com.sferasecurity.platform.api;

import com.sferasecurity.platform.domain.Component;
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

    public record Snapshot(Map<UUID, SecuritySystem> systems, Map<UUID, Component> components) {
        public SecuritySystem systemOf(UUID componentId) {
            Component c = components.get(componentId);
            return c == null ? null : systems.get(c.getSystemId());
        }
    }

    private final SystemRepository systems;
    private final ComponentRepository components;

    public Catalog(SystemRepository systems, ComponentRepository components) {
        this.systems = systems;
        this.components = components;
    }

    public Snapshot load(UUID tenantId) {
        return new Snapshot(
                systems.findByTenantIdOrderByName(tenantId).stream()
                        .collect(Collectors.toMap(SecuritySystem::getId, Function.identity())),
                components.findByTenantIdOrderByName(tenantId).stream()
                        .collect(Collectors.toMap(Component::getId, Function.identity())));
    }
}
