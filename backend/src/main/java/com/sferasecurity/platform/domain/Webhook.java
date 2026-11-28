package com.sferasecurity.platform.domain;

import com.sferasecurity.platform.domain.Types.WebhookEvent;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

/** Outbound HTTPS notification endpoint; payloads are signed with HMAC-SHA256 using the secret. */
@Entity
@Table(name = "webhooks")
public class Webhook {
    @Id
    private UUID id;
    private UUID tenantId;
    private String name;
    private String url;
    private String secret;
    private String events;
    private boolean enabled;
    private Instant createdAt;
    private String lastStatus;
    private Instant lastDeliveryAt;

    protected Webhook() {
    }

    public Webhook(UUID tenantId, String name, String url, String secret, Set<WebhookEvent> events) {
        this.id = UUID.randomUUID();
        this.tenantId = tenantId;
        this.secret = secret;
        this.createdAt = Instant.now();
        update(name, url, events, true);
    }

    public void update(String name, String url, Set<WebhookEvent> events, boolean enabled) {
        this.name = name;
        this.url = url;
        this.events = events.stream().map(Enum::name).sorted().collect(Collectors.joining(","));
        this.enabled = enabled;
    }

    public Set<WebhookEvent> eventSet() {
        Set<WebhookEvent> set = EnumSet.noneOf(WebhookEvent.class);
        if (events != null && !events.isBlank()) {
            Arrays.stream(events.split(",")).map(String::trim).forEach(e -> set.add(WebhookEvent.valueOf(e)));
        }
        return set;
    }

    public void delivered(String status) {
        this.lastStatus = status == null || status.length() <= 120 ? status : status.substring(0, 120);
        this.lastDeliveryAt = Instant.now();
    }

    public UUID getId() { return id; }
    public UUID getTenantId() { return tenantId; }
    public String getName() { return name; }
    public String getUrl() { return url; }
    public String getSecret() { return secret; }
    public boolean isEnabled() { return enabled; }
    public Instant getCreatedAt() { return createdAt; }
    public String getLastStatus() { return lastStatus; }
    public Instant getLastDeliveryAt() { return lastDeliveryAt; }
}
