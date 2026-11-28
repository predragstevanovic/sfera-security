package com.sferasecurity.platform.repo;

import com.sferasecurity.platform.domain.Webhook;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface WebhookRepository extends JpaRepository<Webhook, UUID> {
    List<Webhook> findByTenantIdOrderByName(UUID tenantId);

    List<Webhook> findByTenantIdAndEnabledTrue(UUID tenantId);

    Optional<Webhook> findByIdAndTenantId(UUID id, UUID tenantId);
}
