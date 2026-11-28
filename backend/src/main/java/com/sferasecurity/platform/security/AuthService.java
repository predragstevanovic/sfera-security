package com.sferasecurity.platform.security;

import com.sferasecurity.platform.domain.AppUser;
import com.sferasecurity.platform.domain.AuditEvent;
import com.sferasecurity.platform.domain.Membership;
import com.sferasecurity.platform.domain.Tenant;
import com.sferasecurity.platform.domain.Types.Role;
import com.sferasecurity.platform.repo.AuditRepository;
import com.sferasecurity.platform.repo.MembershipRepository;
import com.sferasecurity.platform.repo.TenantRepository;
import com.sferasecurity.platform.repo.UserRepository;
import java.text.Normalizer;
import java.util.List;
import java.util.Locale;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

@Service
public class AuthService {

    public record TenantSummary(UUID id, String name, String slug, String industry, Role role) {
    }

    public record UserView(UUID id, String email, String fullName) {
    }

    public record Session(String token, String expiresAt, UserView user, TenantSummary activeTenant,
                          List<TenantSummary> tenants) {
    }

    private final UserRepository users;
    private final TenantRepository tenants;
    private final MembershipRepository memberships;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;
    private final LoginThrottle throttle;
    private final AuditRepository audit;
    private final String dummyHash;

    public AuthService(UserRepository users, TenantRepository tenants, MembershipRepository memberships,
                       PasswordEncoder passwordEncoder, JwtService jwtService, LoginThrottle throttle,
                       AuditRepository audit) {
        this.users = users;
        this.tenants = tenants;
        this.memberships = memberships;
        this.passwordEncoder = passwordEncoder;
        this.jwtService = jwtService;
        this.throttle = throttle;
        this.audit = audit;
        this.dummyHash = passwordEncoder.encode(UUID.randomUUID().toString());
    }

    @Transactional
    public Session login(String email, String password, UUID preferredTenant) {
        String key = email.trim().toLowerCase(Locale.ROOT);
        throttle.check(key);
        AppUser user = users.findByEmail(key).orElse(null);
        // Always run bcrypt so response time does not reveal whether the email exists.
        boolean ok = passwordEncoder.matches(password, user == null ? dummyHash : user.getPasswordHash());
        if (user == null || !ok) {
            throttle.failed(key);
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Invalid email or password");
        }
        throttle.succeeded(key);
        List<Membership> all = memberships.findForUser(user.getId());
        if (all.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Your account is not a member of any organization");
        }
        Membership active = all.stream()
                .filter(m -> m.getTenant().getId().equals(preferredTenant))
                .findFirst().orElse(all.getFirst());
        user.markLogin();
        audit.save(new AuditEvent(active.getTenant().getId(), user.getEmail(), "LOGIN", "USER", user.getId(), "Signed in"));
        return session(user, active, all);
    }

    @Transactional(readOnly = true)
    public Session switchTenant(CurrentUser current, UUID tenantId) {
        Membership target = memberships.findOne(current.userId(), tenantId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.FORBIDDEN, "Not a member of that organization"));
        return session(target.getUser(), target, memberships.findForUser(current.userId()));
    }

    @Transactional(readOnly = true)
    public Session me(CurrentUser current) {
        return switchTenant(current, current.tenantId());
    }

    @Transactional
    public Session register(String fullName, String email, String password, String organization, String industry) {
        String normalized = email.trim().toLowerCase(Locale.ROOT);
        if (users.existsByEmail(normalized)) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "An account with this email already exists");
        }
        Tenant tenant = tenants.save(new Tenant(organization.trim(), uniqueSlug(organization), industry));
        AppUser user = users.save(new AppUser(normalized, fullName.trim(), passwordEncoder.encode(password)));
        Membership m = memberships.save(new Membership(user, tenant, Role.ADMIN));
        audit.save(new AuditEvent(tenant.getId(), user.getEmail(), "TENANT_CREATED", "TENANT", tenant.getId(), tenant.getName()));
        return session(user, m, List.of(m));
    }

    private Session session(AppUser user, Membership active, List<Membership> all) {
        JwtService.IssuedToken token = jwtService.issue(user, active);
        return new Session(token.token(), token.expiresAt().toString(),
                new UserView(user.getId(), user.getEmail(), user.getFullName()),
                summary(active), all.stream().map(AuthService::summary).toList());
    }

    private static TenantSummary summary(Membership m) {
        Tenant t = m.getTenant();
        return new TenantSummary(t.getId(), t.getName(), t.getSlug(), t.getIndustry(), m.getRole());
    }

    public String uniqueSlug(String name) {
        String base = Normalizer.normalize(name, Normalizer.Form.NFD)
                .replaceAll("\\p{M}", "")
                .toLowerCase(Locale.ROOT)
                .replaceAll("[^a-z0-9]+", "-")
                .replaceAll("(^-|-$)", "");
        if (base.isBlank()) {
            base = "org";
        }
        base = base.length() > 60 ? base.substring(0, 60) : base;
        String slug = base;
        int i = 2;
        while (tenants.existsBySlug(slug)) {
            slug = base + "-" + i++;
        }
        return slug;
    }
}
