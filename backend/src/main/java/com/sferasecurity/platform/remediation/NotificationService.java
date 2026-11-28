package com.sferasecurity.platform.remediation;

import com.sferasecurity.platform.domain.Tenant;
import com.sferasecurity.platform.domain.Types.WebhookEvent;
import com.sferasecurity.platform.domain.Webhook;
import com.sferasecurity.platform.repo.TenantRepository;
import com.sferasecurity.platform.repo.WebhookRepository;
import java.net.InetAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;
import tools.jackson.databind.json.JsonMapper;

/**
 * Delivers signed webhook notifications (Slack/Teams-compatible "text" field included).
 * Header {@code X-Sfera-Signature: sha256=<hex HMAC of body>} lets receivers verify origin.
 * Targets must be public HTTPS hosts; private, loopback and link-local addresses are refused
 * both when saving and again at delivery time (DNS rebinding).
 */
@Service
public class NotificationService {

    private static final Logger log = LoggerFactory.getLogger(NotificationService.class);
    private static final JsonMapper JSON = JsonMapper.builder().build();

    private final WebhookRepository webhooks;
    private final TenantRepository tenants;
    private final TransactionTemplate tx;
    private final HttpClient http = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(5))
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();
    private final ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor();

    public NotificationService(WebhookRepository webhooks, TenantRepository tenants, TransactionTemplate tx) {
        this.webhooks = webhooks;
        this.tenants = tenants;
        this.tx = tx;
    }

    /** Fire-and-forget: notifies every enabled webhook of the tenant subscribed to the event. */
    public void publish(UUID tenantId, WebhookEvent event, String text, Map<String, Object> data) {
        executor.submit(() -> {
            try {
                for (Webhook w : webhooks.findByTenantIdAndEnabledTrue(tenantId)) {
                    if (w.eventSet().contains(event)) {
                        deliver(w, event, text, data);
                    }
                }
            } catch (Exception e) {
                log.warn("Webhook publish failed: {}", e.getMessage());
            }
        });
    }

    /** Sends one delivery synchronously and records the outcome; used by the "Send test" button. */
    public String deliver(Webhook w, WebhookEvent event, String text, Map<String, Object> data) {
        String status;
        try {
            validateTarget(w.getUrl());
            Tenant tenant = tenants.findById(w.getTenantId()).orElseThrow();
            Map<String, Object> payload = new LinkedHashMap<>();
            payload.put("text", "[Sfera · " + tenant.getName() + "] " + text);
            payload.put("event", event.name());
            payload.put("tenant", Map.of("id", tenant.getId().toString(), "name", tenant.getName()));
            payload.put("occurredAt", Instant.now().toString());
            payload.put("data", data);
            String body = JSON.writeValueAsString(payload);
            HttpResponse<Void> res = http.send(HttpRequest.newBuilder(URI.create(w.getUrl()))
                    .timeout(Duration.ofSeconds(8))
                    .header("Content-Type", "application/json")
                    .header("User-Agent", "Sfera-Webhooks/1.0")
                    .header("X-Sfera-Event", event.name())
                    .header("X-Sfera-Signature", "sha256=" + hmac(w.getSecret(), body))
                    .POST(HttpRequest.BodyPublishers.ofString(body)).build(), HttpResponse.BodyHandlers.discarding());
            status = "HTTP " + res.statusCode();
        } catch (Exception e) {
            status = "Error: " + e.getMessage();
        }
        String finalStatus = status;
        tx.executeWithoutResult(s -> webhooks.findById(w.getId()).ifPresent(fresh -> {
            fresh.delivered(finalStatus);
            webhooks.save(fresh);
        }));
        return status;
    }

    /** Only public HTTPS endpoints; rejects internal networks to prevent SSRF. */
    public static void validateTarget(String url) {
        URI uri;
        try {
            uri = URI.create(url);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Invalid URL");
        }
        if (!"https".equalsIgnoreCase(uri.getScheme()) || uri.getHost() == null || uri.getUserInfo() != null) {
            throw new IllegalArgumentException("Webhook URL must be https://host/...");
        }
        try {
            for (InetAddress a : InetAddress.getAllByName(uri.getHost())) {
                byte[] b = a.getAddress();
                boolean cgnat = b.length == 4 && (b[0] & 0xff) == 100 && (b[1] & 0xc0) == 64;
                boolean ula = b.length == 16 && (b[0] & 0xfe) == 0xfc;
                if (a.isLoopbackAddress() || a.isAnyLocalAddress() || a.isSiteLocalAddress() || a.isLinkLocalAddress()
                        || a.isMulticastAddress() || cgnat || ula) {
                    throw new IllegalArgumentException("Webhook host resolves to a private address");
                }
            }
        } catch (java.net.UnknownHostException e) {
            throw new IllegalArgumentException("Webhook host cannot be resolved");
        }
    }

    static String hmac(String secret, String body) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            return HexFormat.of().formatHex(mac.doFinal(body.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
