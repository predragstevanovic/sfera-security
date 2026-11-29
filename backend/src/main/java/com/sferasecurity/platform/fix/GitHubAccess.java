package com.sferasecurity.platform.fix;

import com.sferasecurity.platform.config.SferaProperties;
import com.sferasecurity.platform.domain.Types.Role;
import com.sferasecurity.platform.repo.MembershipRepository;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import org.springframework.stereotype.Service;

/**
 * Decides which tenants may use the platform's GitHub token. The token belongs to the
 * platform owner, so only organizations administered by a trusted admin
 * ({@code SFERA_FIX_TRUSTED_ADMINS}) can scan private repositories or open pull requests with it.
 * Everyone else (e.g. the public demo organizations) gets anonymous, public-only access.
 */
@Service
public class GitHubAccess {

    private final MembershipRepository memberships;
    private final GitHubClient authenticated;
    private final GitHubClient anonymous = new GitHubClient(null);
    private final String token;
    private final Set<String> trustedAdmins;

    public GitHubAccess(MembershipRepository memberships, SferaProperties props) {
        this.memberships = memberships;
        SferaProperties.Fix fix = props.fix();
        this.token = fix == null || fix.githubToken() == null || fix.githubToken().isBlank() ? null : fix.githubToken().trim();
        this.authenticated = new GitHubClient(token);
        List<String> admins = fix == null || fix.trustedAdmins() == null ? List.of() : fix.trustedAdmins();
        this.trustedAdmins = admins.stream().map(s -> s.trim().toLowerCase(Locale.ROOT)).filter(s -> !s.isEmpty())
                .collect(Collectors.toUnmodifiableSet());
    }

    /** True when a token is configured and a trusted admin administers the tenant. */
    public boolean trusted(UUID tenantId) {
        if (token == null || trustedAdmins.isEmpty() || tenantId == null) {
            return false;
        }
        return memberships.findForTenant(tenantId).stream().anyMatch(m -> m.getRole() == Role.ADMIN
                && trustedAdmins.contains(m.getUser().getEmail().toLowerCase(Locale.ROOT)));
    }

    /** The client a tenant may use: authenticated for trusted tenants, anonymous otherwise. */
    public GitHubClient client(UUID tenantId) {
        return trusted(tenantId) ? authenticated : anonymous;
    }

    /** Token for cloning private repositories, only for trusted tenants. */
    public String cloneToken(UUID tenantId) {
        return trusted(tenantId) ? token : null;
    }

    public boolean configured() {
        return token != null;
    }
}
