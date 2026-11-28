package com.sferasecurity.platform.repo;

import com.sferasecurity.platform.domain.FindingActivity;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface ActivityRepository extends JpaRepository<FindingActivity, UUID> {
    List<FindingActivity> findByTenantIdAndFindingIdOrderByCreatedAtAsc(UUID tenantId, UUID findingId);

    Optional<FindingActivity> findByIdAndTenantId(UUID id, UUID tenantId);
}
