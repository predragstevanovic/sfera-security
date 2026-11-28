package com.sferasecurity.platform.security;

import com.sferasecurity.platform.domain.Types.Role;
import java.util.UUID;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.http.HttpStatus;

/**
 * The authenticated caller. The tenant is read from the signed JWT only, never from a
 * request body or header, so a client cannot switch tenants by editing a payload.
 */
public record CurrentUser(UUID userId, String email, String name, UUID tenantId, Role role) {

    public static CurrentUser get() {
        if (SecurityContextHolder.getContext().getAuthentication() instanceof JwtAuthenticationToken token) {
            Jwt jwt = token.getToken();
            return new CurrentUser(
                    UUID.fromString(jwt.getSubject()),
                    jwt.getClaimAsString("email"),
                    jwt.getClaimAsString("name"),
                    UUID.fromString(jwt.getClaimAsString("tid")),
                    Role.valueOf(jwt.getClaimAsString("role")));
        }
        throw new ResponseStatusException(HttpStatus.UNAUTHORIZED);
    }

    public void requireWrite() {
        if (role == Role.VIEWER) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Viewer role is read-only");
        }
    }

    public void requireAdmin() {
        if (role != Role.ADMIN) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Tenant admin role required");
        }
    }
}
