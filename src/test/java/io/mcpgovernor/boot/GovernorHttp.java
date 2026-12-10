package io.mcpgovernor.boot;

import com.fasterxml.jackson.databind.JsonNode;
import io.mcpgovernor.json.Json;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;

/** Minimal HTTP client for the admin API in tests. */
record GovernorHttp(int port) {

    private static final HttpClient CLIENT = HttpClient.newHttpClient();

    record Response(int status, String body) {
        JsonNode json() {
            return Json.parseObject(body.getBytes(StandardCharsets.UTF_8));
        }

        JsonNode jsonArray() throws Exception {
            return Json.SNAKE.readTree(body);
        }
    }

    Response get(String path, String bearer) throws Exception {
        return send(HttpRequest.newBuilder(uri(path)).GET(), bearer);
    }

    Response post(String path, String bearer, String json) throws Exception {
        return send(HttpRequest.newBuilder(uri(path)).header("Content-Type", "application/json")
                .POST(json == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(json)), bearer);
    }

    private URI uri(String path) {
        return URI.create("http://localhost:" + port + path);
    }

    private static Response send(HttpRequest.Builder b, String bearer) throws Exception {
        if (bearer != null) {
            b.header("Authorization", "Bearer " + bearer);
        }
        HttpResponse<String> r = CLIENT.send(b.build(), HttpResponse.BodyHandlers.ofString());
        return new Response(r.statusCode(), r.body());
    }
}
