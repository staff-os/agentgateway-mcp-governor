package io.mcpgovernor.approval;

import io.mcpgovernor.json.Json;
import io.mcpgovernor.metrics.Metrics;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Posts {@code {"event": "approval.requested" | "approval.decided", "approval": {...}}} to an IM bot
 * or ticketing adapter, which renders the request and calls the admin API with the decision.
 * Fire-and-forget: a failed notification is logged and counted, the request stays pending.
 */
public final class WebhookNotifier implements ApprovalNotifier {

    private static final Logger log = LoggerFactory.getLogger(WebhookNotifier.class);

    private final HttpClient http;
    private final URI url;
    private final Duration timeout;
    private final String token;
    private final Metrics metrics;

    public WebhookNotifier(String url, Duration timeout, String token, Metrics metrics) {
        this.url = URI.create(url);
        this.timeout = timeout;
        this.token = token;
        this.metrics = metrics;
        this.http = HttpClient.newBuilder().connectTimeout(timeout).build();
    }

    @Override
    public void requested(ApprovalRequest r) {
        send("approval.requested", r);
    }

    @Override
    public void decided(ApprovalRequest r) {
        send("approval.decided", r);
    }

    private void send(String event, ApprovalRequest r) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("event", event);
        body.put("approval", r);
        HttpRequest.Builder b = HttpRequest.newBuilder(url)
                .timeout(timeout)
                .header("content-type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(Json.snake(body)));
        if (token != null && !token.isBlank()) {
            b.header("authorization", "Bearer " + token);
        }
        http.sendAsync(b.build(), HttpResponse.BodyHandlers.discarding()).whenComplete((resp, err) -> {
            if (err != null || resp.statusCode() / 100 != 2) {
                metrics.inc("governor_approval_notify_total", "result", "error");
                log.warn("approval webhook failed for {}: {}", r.id(), err != null ? err.toString() : "HTTP " + resp.statusCode());
            } else {
                metrics.inc("governor_approval_notify_total", "result", "ok");
            }
        });
    }
}
