package com.sferasecurity.platform.api;

import com.sferasecurity.platform.domain.Types.WebhookEvent;
import com.sferasecurity.platform.domain.Webhook;
import com.sferasecurity.platform.remediation.NotificationService;
import com.sferasecurity.platform.repo.WebhookRepository;
import com.sferasecurity.platform.security.CurrentUser;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.Size;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.EnumSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/** Admin-managed notification endpoints (Slack, Teams, SIEM, ticketing). */
@RestController
@RequestMapping("/api/webhooks")
public class WebhookController {

    public record WebhookRequest(@NotBlank @Size(max = 120) String name, @NotBlank @Size(max = 500) String url,
                                 @NotEmpty Set<WebhookEvent> events, Boolean enabled) {
    }

    /** The signing secret is returned only once, on creation. */
    public record WebhookView(UUID id, String name, String url, Set<WebhookEvent> events, boolean enabled,
                              Instant createdAt, String lastStatus, Instant lastDeliveryAt, String secret) {
    }

    private static final SecureRandom RANDOM = new SecureRandom();

    private final WebhookRepository webhooks;
    private final NotificationService notifications;
    private final AuditService audit;

    public WebhookController(WebhookRepository webhooks, NotificationService notifications, AuditService audit) {
        this.webhooks = webhooks;
        this.notifications = notifications;
        this.audit = audit;
    }

    @GetMapping
    @Transactional(readOnly = true)
    public List<WebhookView> list() {
        CurrentUser user = CurrentUser.get();
        user.requireAdmin();
        return webhooks.findByTenantIdOrderByName(user.tenantId()).stream().map(w -> view(w, null)).toList();
    }

    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    @Transactional
    public WebhookView create(@Valid @RequestBody WebhookRequest req) {
        CurrentUser user = CurrentUser.get();
        user.requireAdmin();
        validate(req.url());
        byte[] raw = new byte[24];
        RANDOM.nextBytes(raw);
        String secret = "whsec_" + HexFormat.of().formatHex(raw);
        Webhook w = webhooks.save(new Webhook(user.tenantId(), req.name().trim(), req.url().trim(), secret,
                EnumSet.copyOf(req.events())));
        audit.record(user, "WEBHOOK_CREATED", "WEBHOOK", w.getId(), w.getName() + " · " + w.getUrl());
        return view(w, secret);
    }

    @PutMapping("/{id}")
    @Transactional
    public WebhookView update(@PathVariable UUID id, @Valid @RequestBody WebhookRequest req) {
        CurrentUser user = CurrentUser.get();
        user.requireAdmin();
        Webhook w = load(id, user);
        validate(req.url());
        w.update(req.name().trim(), req.url().trim(), EnumSet.copyOf(req.events()), req.enabled() == null || req.enabled());
        audit.record(user, "WEBHOOK_UPDATED", "WEBHOOK", w.getId(), w.getName());
        return view(w, null);
    }

    @DeleteMapping("/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @Transactional
    public void delete(@PathVariable UUID id) {
        CurrentUser user = CurrentUser.get();
        user.requireAdmin();
        Webhook w = load(id, user);
        webhooks.delete(w);
        audit.record(user, "WEBHOOK_DELETED", "WEBHOOK", w.getId(), w.getName());
    }

    /** Sends a signed sample event synchronously and returns the receiver's HTTP status. */
    @PostMapping("/{id}/test")
    public Map<String, String> test(@PathVariable UUID id) {
        CurrentUser user = CurrentUser.get();
        user.requireAdmin();
        Webhook w = load(id, user);
        String status = notifications.deliver(w, WebhookEvent.FINDING_CRITICAL, "Test notification from Sfera Security",
                Map.of("test", true, "sentBy", user.email()));
        return Map.of("status", status);
    }

    private Webhook load(UUID id, CurrentUser user) {
        return webhooks.findByIdAndTenantId(id, user.tenantId())
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Webhook not found"));
    }

    private static void validate(String url) {
        try {
            NotificationService.validateTarget(url.trim());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    private static WebhookView view(Webhook w, String secret) {
        return new WebhookView(w.getId(), w.getName(), w.getUrl(), w.eventSet(), w.isEnabled(), w.getCreatedAt(),
                w.getLastStatus(), w.getLastDeliveryAt(), secret);
    }
}
