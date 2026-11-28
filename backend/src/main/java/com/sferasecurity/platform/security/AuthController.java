package com.sferasecurity.platform.security;

import com.sferasecurity.platform.config.SferaProperties;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.util.List;
import java.util.UUID;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/auth")
public class AuthController {

    public record LoginRequest(@NotBlank @Email String email, @NotBlank String password, UUID tenantId) {
    }

    public record RegisterRequest(@NotBlank @Size(max = 120) String fullName,
                                  @NotBlank @Email @Size(max = 190) String email,
                                  @NotBlank @Size(min = 10, max = 100) String password,
                                  @NotBlank @Size(max = 120) String organization,
                                  @Size(max = 80) String industry) {
    }

    public record SwitchRequest(@NotNull UUID tenantId) {
    }

    public record DemoAccount(String email, String password, String description) {
    }

    private final AuthService auth;
    private final SferaProperties props;

    public AuthController(AuthService auth, SferaProperties props) {
        this.auth = auth;
        this.props = props;
    }

    @PostMapping("/login")
    public AuthService.Session login(@Valid @RequestBody LoginRequest req) {
        return auth.login(req.email(), req.password(), req.tenantId());
    }

    @PostMapping("/register")
    public AuthService.Session register(@Valid @RequestBody RegisterRequest req) {
        return auth.register(req.fullName(), req.email(), req.password(), req.organization(), req.industry());
    }

    @PostMapping("/switch-tenant")
    public AuthService.Session switchTenant(@Valid @RequestBody SwitchRequest req) {
        return auth.switchTenant(CurrentUser.get(), req.tenantId());
    }

    @GetMapping("/me")
    public AuthService.Session me() {
        return auth.me(CurrentUser.get());
    }

    /** Public demo credentials, only exposed while the demo dataset is enabled. */
    @GetMapping("/demo-accounts")
    public List<DemoAccount> demoAccounts() {
        if (!props.demo().seed()) {
            return List.of();
        }
        return List.of(
                new DemoAccount("ciso@sfera.demo", "SferaDemo!2026", "Admin in all 3 organizations"),
                new DemoAccount("analyst@acme.demo", "SferaDemo!2026", "Analyst at Acme Fintech"),
                new DemoAccount("viewer@helios.demo", "SferaDemo!2026", "Read-only at Helios Health"));
    }
}
