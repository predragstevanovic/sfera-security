package com.sferasecurity.platform.repo;

import com.sferasecurity.platform.domain.Campaign;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface CampaignRepository extends JpaRepository<Campaign, UUID> {
    List<Campaign> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);

    Optional<Campaign> findByIdAndTenantId(UUID id, UUID tenantId);
}
