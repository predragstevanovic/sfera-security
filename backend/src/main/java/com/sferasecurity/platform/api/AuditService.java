package com.sferasecurity.platform.api;

import com.sferasecurity.platform.domain.AuditEvent;
import com.sferasecurity.platform.repo.AuditRepository;
import com.sferasecurity.platform.security.CurrentUser;
import java.util.UUID;
import org.springframework.stereotype.Service;

/** Records security-relevant actions per tenant (who did what, when). */
@Service
public class AuditService {

    private final AuditRepository audit;

    public AuditService(AuditRepository audit) {
        this.audit = audit;
    }

    public void record(CurrentUser user, String action, String targetType, UUID targetId, String details) {
        audit.save(new AuditEvent(user.tenantId(), user.email(), action, targetType, targetId, details));
    }

    public void record(UUID tenantId, String actor, String action, String targetType, UUID targetId, String details) {
        audit.save(new AuditEvent(tenantId, actor, action, targetType, targetId, details));
    }
}
