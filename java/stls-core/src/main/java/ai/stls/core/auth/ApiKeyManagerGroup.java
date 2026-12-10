package ai.stls.core.auth;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;

/**
 * Manages the lifecycle of a set of {@link ApiKeyManager}s with a single
 * call. Port of {@code ApiKeyManagerGroup} in python/stls-core and
 * node/stls-core (auth/manager.ts).
 */
public final class ApiKeyManagerGroup {

    private final Map<String, ApiKeyManager> managers = new LinkedHashMap<>();

    /** Adds a manager to the group. {@code manager == null} is silently ignored. */
    public ApiKeyManagerGroup add(String name, ApiKeyManager manager) {
        if (manager != null) {
            managers.put(name, manager);
        }
        return this;
    }

    public ApiKeyManager get(String name) {
        return managers.get(name);
    }

    public CompletableFuture<Void> start() {
        CompletableFuture<Void> chain = CompletableFuture.completedFuture(null);
        for (ApiKeyManager manager : managers.values()) {
            chain = chain.thenCompose(v -> manager.start());
        }
        return chain;
    }

    public CompletableFuture<Void> stop() {
        List<ApiKeyManager> reversed = new ArrayList<>(managers.values());
        Collections.reverse(reversed);
        CompletableFuture<Void> chain = CompletableFuture.completedFuture(null);
        for (ApiKeyManager manager : reversed) {
            chain = chain.thenCompose(v -> manager.stop());
        }
        return chain;
    }

    public CompletableFuture<Map<String, Object>> health() {
        CompletableFuture<Map<String, Object>> chain = CompletableFuture.completedFuture(new LinkedHashMap<>());
        for (Map.Entry<String, ApiKeyManager> entry : managers.entrySet()) {
            chain = chain.thenCompose(results -> entry.getValue().health()
                    .handle((h, error) -> {
                        if (error != null) {
                            Map<String, Object> errorResult = new LinkedHashMap<>();
                            errorResult.put("status", "error");
                            errorResult.put("auth_manager", "error");
                            errorResult.put("error", error.getMessage());
                            results.put(entry.getKey(), errorResult);
                        } else {
                            results.put(entry.getKey(), h);
                        }
                        return results;
                    }));
        }
        return chain.thenApply(results -> {
            boolean allOk = results.values().stream()
                    .allMatch(r -> "ok".equals(((Map<?, ?>) r).get("status")));
            Map<String, Object> withStatus = new LinkedHashMap<>();
            withStatus.put("status", allOk ? "ok" : "degraded");
            withStatus.putAll(results);
            return withStatus;
        });
    }

    public int size() {
        return managers.size();
    }

    public boolean has(String name) {
        return managers.containsKey(name);
    }
}
