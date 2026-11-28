package com.sferasecurity.platform.repo;

import com.sferasecurity.platform.domain.SavedView;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface SavedViewRepository extends JpaRepository<SavedView, UUID> {
    List<SavedView> findByTenantIdAndUserIdOrderByName(UUID tenantId, UUID userId);

    Optional<SavedView> findByIdAndTenantIdAndUserId(UUID id, UUID tenantId, UUID userId);
}
