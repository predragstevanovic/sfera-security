package com.sferasecurity.platform.repo;

import com.sferasecurity.platform.domain.Membership;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;

public interface MembershipRepository extends JpaRepository<Membership, UUID> {

    @Query("select m from Membership m join fetch m.tenant where m.user.id = :userId order by m.tenant.name")
    List<Membership> findForUser(UUID userId);

    @Query("select m from Membership m join fetch m.tenant join fetch m.user where m.user.id = :userId and m.tenant.id = :tenantId")
    Optional<Membership> findOne(UUID userId, UUID tenantId);

    @Query("select m from Membership m join fetch m.user where m.tenant.id = :tenantId order by m.user.fullName")
    List<Membership> findForTenant(UUID tenantId);
}
