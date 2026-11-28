package com.sferasecurity.platform.repo;

import com.sferasecurity.platform.domain.Finding;
import com.sferasecurity.platform.domain.Types.FindingStatus;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;
import org.springframework.data.jpa.repository.Query;

public interface FindingRepository extends JpaRepository<Finding, UUID>, JpaSpecificationExecutor<Finding> {

    List<Finding> findByComponentId(UUID componentId);

    Optional<Finding> findByIdAndTenantId(UUID id, UUID tenantId);

    List<Finding> findByTenantIdAndStatus(UUID tenantId, FindingStatus status);

    List<Finding> findByTenantIdAndComponentIdInAndStatus(UUID tenantId, List<UUID> componentIds, FindingStatus status);

    List<Finding> findByTenantIdAndLastScanId(UUID tenantId, UUID scanId);

    @Query("select f from Finding f where f.tenantId = :tenantId and (f.firstSeenAt >= :since or f.resolvedAt >= :since)")
    List<Finding> findActivitySince(UUID tenantId, Instant since);

    @Query("select f from Finding f where f.tenantId = :tenantId and f.status = 'RESOLVED' and f.resolvedAt >= :since")
    List<Finding> findResolvedSince(UUID tenantId, Instant since);
}
