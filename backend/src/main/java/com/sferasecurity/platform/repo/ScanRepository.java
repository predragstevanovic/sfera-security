package com.sferasecurity.platform.repo;

import com.sferasecurity.platform.domain.Scan;
import com.sferasecurity.platform.domain.Types.ScanStatus;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;

public interface ScanRepository extends JpaRepository<Scan, UUID> {
    List<Scan> findByTenantIdOrderByQueuedAtDesc(UUID tenantId, Pageable pageable);

    List<Scan> findByTenantIdAndComponentIdOrderByQueuedAtDesc(UUID tenantId, UUID componentId, Pageable pageable);

    Optional<Scan> findByIdAndTenantId(UUID id, UUID tenantId);

    List<Scan> findByStatusIn(Collection<ScanStatus> statuses);

    boolean existsByComponentIdAndStatusIn(UUID componentId, Collection<ScanStatus> statuses);
}
