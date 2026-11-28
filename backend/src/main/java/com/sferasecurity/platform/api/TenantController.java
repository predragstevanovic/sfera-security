package com.sferasecurity.platform.api;

import com.sferasecurity.platform.api.Dtos.SlaPolicy;
import com.sferasecurity.platform.api.Dtos.TenantUpdate;
import com.sferasecurity.platform.api.Dtos.TenantView;
import com.sferasecurity.platform.domain.AppUser;
import com.sferasecurity.platform.domain.AuditEvent;
import com.sferasecurity.platform.domain.Membership;
import com.sferasecurity.platform.domain.Tenant;
import com.sferasecurity.platform.domain.Types.Role;
import com.sferasecurity.platform.repo.AuditRepository;
import com.sferasecurity.platform.repo.MembershipRepository;
import com.sferasecurity.platform.repo.TenantRepository;
import com.sferasecurity.platform.repo.UserRepository;
import com.sferasecurity.platform.security.CurrentUser;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.UUID;
import org.springframework.data.domain.PageRequest;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/api/tenant")
public class TenantController {

    public record MemberView(UUID membershipId, UUID userId, String email, String fullName, Role role,
                             Instant joinedAt, Instant lastLoginAt) {
    }

    public record InviteRequest(@NotBlank @Email String email, @NotBlank @Size(max = 120) String fullName,
                                @NotNull Role role) {
    }

    public record InviteResult(MemberView member, String temporaryPassword) {
    }

    public record RoleChange(@NotNull Role role) {
    }

    public record DeleteRequest(@NotBlank String confirmSlug) {
    }

    public record AuditView(UUID id, String actorEmail, String action, String targetType, UUID targetId,
                            String details, Instant createdAt) {
    }

    private static final SecureRandom RANDOM = new SecureRandom();

    private final TenantRepository tenants;
    private final MembershipRepository memberships;
    private final UserRepository users;
    private final AuditRepository auditRepository;
    private final AuditService audit;
    private final PasswordEncoder passwordEncoder;

    public TenantController(TenantRepository tenants, MembershipRepository memberships, UserRepository users,
                            AuditRepository auditRepository, AuditService audit, PasswordEncoder passwordEncoder) {
        this.tenants = tenants;
        this.memberships = memberships;
        this.users = users;
        this.auditRepository = auditRepository;
        this.audit = audit;
        this.passwordEncoder = passwordEncoder;
    }

    @GetMapping
    @Transactional(readOnly = true)
    public TenantView get() {
        return view(tenant(CurrentUser.get()));
    }

    @PutMapping
    @Transactional
    public TenantView update(@Valid @RequestBody TenantUpdate req) {
        CurrentUser user = CurrentUser.get();
        user.requireAdmin();
        Tenant t = tenant(user);
        t.setName(req.name().trim());
        t.setIndustry(req.industry());
        audit.record(user, "TENANT_UPDATED", "TENANT", t.getId(), t.getName());
        return view(t);
    }

    /** Changes apply to new findings; existing due dates are kept, as the SLA clock already started. */
    @PutMapping("/sla")
    @Transactional
    public TenantView updateSla(@Valid @RequestBody SlaPolicy req) {
        CurrentUser user = CurrentUser.get();
        user.requireAdmin();
        Tenant t = tenant(user);
        if (!(req.criticalDays() <= req.highDays() && req.highDays() <= req.mediumDays()
                && req.mediumDays() <= req.lowDays())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                    "SLA windows must not get shorter for lower severities");
        }
        t.updateSla(req.criticalDays(), req.highDays(), req.mediumDays(), req.lowDays());
        audit.record(user, "SLA_POLICY_UPDATED", "TENANT", t.getId(), String.format(
                "CRITICAL %dd · HIGH %dd · MEDIUM %dd · LOW %dd",
                req.criticalDays(), req.highDays(), req.mediumDays(), req.lowDays()));
        return view(t);
    }

    /**
     * Permanently deletes the organization and everything it owns (systems, components, findings,
     * scans, audit log, uploads). Requires the admin to type the tenant slug. User accounts survive.
     */
    @DeleteMapping
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @Transactional
    public void deleteOrganization(@Valid @RequestBody DeleteRequest req) {
        CurrentUser user = CurrentUser.get();
        user.requireAdmin();
        Tenant t = tenant(user);
        if (!t.getSlug().equals(req.confirmSlug().trim())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Type the organization slug to confirm");
        }
        tenants.delete(t);
        try {
            java.nio.file.Path dir = java.nio.file.Path.of(System.getenv().getOrDefault("UPLOAD_DIR", "/data/uploads"), t.getId().toString());
            if (java.nio.file.Files.exists(dir)) {
                try (var walk = java.nio.file.Files.walk(dir)) {
                    walk.sorted(java.util.Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
                }
            }
        } catch (java.io.IOException ignored) {
            // uploads are best-effort cleanup
        }
    }

    @GetMapping("/members")
    @Transactional(readOnly = true)
    public List<MemberView> members() {
        return memberships.findForTenant(CurrentUser.get().tenantId()).stream().map(TenantController::member).toList();
    }

    @PostMapping("/members")
    @ResponseStatus(HttpStatus.CREATED)
    @Transactional
    public InviteResult invite(@Valid @RequestBody InviteRequest req) {
        CurrentUser user = CurrentUser.get();
        user.requireAdmin();
        Tenant t = tenant(user);
        String email = req.email().trim().toLowerCase(Locale.ROOT);
        String temp = null;
        AppUser target = users.findByEmail(email).orElse(null);
        if (target == null) {
            temp = temporaryPassword();
            target = users.save(new AppUser(email, req.fullName().trim(), passwordEncoder.encode(temp)));
        } else if (memberships.findOne(target.getId(), t.getId()).isPresent()) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "User is already a member");
        }
        Membership m = memberships.save(new Membership(target, t, req.role()));
        audit.record(user, "MEMBER_ADDED", "USER", target.getId(), email + " as " + req.role());
        return new InviteResult(member(m), temp);
    }

    @PatchMapping("/members/{membershipId}")
    @Transactional
    public MemberView changeRole(@PathVariable UUID membershipId, @Valid @RequestBody RoleChange req) {
        CurrentUser user = CurrentUser.get();
        user.requireAdmin();
        Membership m = membership(membershipId, user);
        if (m.getUser().getId().equals(user.userId()) && req.role() != Role.ADMIN) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "You cannot demote yourself");
        }
        m.setRole(req.role());
        audit.record(user, "MEMBER_ROLE_CHANGED", "USER", m.getUser().getId(), m.getUser().getEmail() + " → " + req.role());
        return member(m);
    }

    @DeleteMapping("/members/{membershipId}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @Transactional
    public void remove(@PathVariable UUID membershipId) {
        CurrentUser user = CurrentUser.get();
        user.requireAdmin();
        Membership m = membership(membershipId, user);
        if (m.getUser().getId().equals(user.userId())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "You cannot remove yourself");
        }
        memberships.delete(m);
        audit.record(user, "MEMBER_REMOVED", "USER", m.getUser().getId(), m.getUser().getEmail());
    }

    @GetMapping("/audit")
    @Transactional(readOnly = true)
    public List<AuditView> auditLog(@RequestParam(defaultValue = "100") int limit) {
        CurrentUser user = CurrentUser.get();
        List<AuditEvent> events = auditRepository.findByTenantIdOrderByCreatedAtDesc(user.tenantId(),
                PageRequest.of(0, Math.min(Math.max(limit, 1), 500)));
        return events.stream().map(e -> new AuditView(e.getId(), e.getActorEmail(), e.getAction(), e.getTargetType(),
                e.getTargetId(), e.getDetails(), e.getCreatedAt())).toList();
    }

    private Membership membership(UUID id, CurrentUser user) {
        return memberships.findById(id)
                .filter(m -> m.getTenant().getId().equals(user.tenantId()))
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Member not found"));
    }

    private Tenant tenant(CurrentUser user) {
        return tenants.findById(user.tenantId()).orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
    }

    private static TenantView view(Tenant t) {
        return new TenantView(t.getId(), t.getName(), t.getSlug(), t.getIndustry(), t.getCreatedAt(),
                new SlaPolicy(t.getSlaCriticalDays(), t.getSlaHighDays(), t.getSlaMediumDays(), t.getSlaLowDays()));
    }

    private static MemberView member(Membership m) {
        return new MemberView(m.getId(), m.getUser().getId(), m.getUser().getEmail(), m.getUser().getFullName(),
                m.getRole(), m.getCreatedAt(), m.getUser().getLastLoginAt());
    }

    private static String temporaryPassword() {
        String alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789";
        StringBuilder sb = new StringBuilder("Sf-");
        for (int i = 0; i < 14; i++) {
            sb.append(alphabet.charAt(RANDOM.nextInt(alphabet.length())));
        }
        return sb.toString();
    }
}
