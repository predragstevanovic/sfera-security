package com.sferasecurity.platform.repo;

import com.sferasecurity.platform.domain.SecuritySystem;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface SystemRepository extends JpaRepository<SecuritySystem, UUID> {
    List<SecuritySystem> findByTenantIdOrderByName(UUID tenantId);

    Optional<SecuritySystem> findByIdAndTenantId(UUID id, UUID tenantId);
}
