package com.sferasecurity.platform.repo;

import com.sferasecurity.platform.domain.Component;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface ComponentRepository extends JpaRepository<Component, UUID> {
    List<Component> findByTenantIdOrderByName(UUID tenantId);

    List<Component> findByTenantIdAndSystemIdOrderByName(UUID tenantId, UUID systemId);

    Optional<Component> findByIdAndTenantId(UUID id, UUID tenantId);

    List<Component> findByScanCadenceNot(com.sferasecurity.platform.domain.Types.ScanCadence cadence);
}
