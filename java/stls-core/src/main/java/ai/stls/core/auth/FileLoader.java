package ai.stls.core.auth;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;

import static ai.stls.core.StlsCoreConstants.ENV_AUTH_KEYS_FILE;

/**
 * Loads API keys from a JSON file. Path from {@code AUTH_KEYS_FILE}.
 * Reloads at runtime: mtime is compared on every {@link #loadAll}.
 *
 * JSON format (flat list) or an object with a {@code "keys"} array:
 * {@code [{ "key_id": "...", "client_id": "...", "scopes": ["secure-a2a"] }, ...]}
 *
 * If {@code "raw_key"} appears instead of {@code "key_id"}, the loader
 * hashes it and discards the plaintext from memory.
 *
 * Port of FileLoader in python/stls-core and node/stls-core
 * (auth/loaders.ts) — <b>JSON only here</b>: Python/Node both support
 * YAML too, but only via an optional dependency (PyYAML / the
 * {@code yaml} npm package) that falls back to JSON when absent. Java
 * has no equivalent lightweight built-in YAML parser, and adding a YAML
 * library just for this one optional loader isn't worth it yet — so this
 * port behaves as if that optional dependency were always absent: JSON
 * only, same fallback Python/Node already have. A {@code .yaml}/{@code
 * .yml} file containing actual YAML (not valid JSON) fails to parse here
 * and {@link #loadAll} returns an empty list, same as the other two
 * when the optional YAML library isn't installed.
 */
public final class FileLoader implements ApiKeyLoader {

    private static final ObjectMapper JSON = new ObjectMapper();

    private final Path filePath;
    private long lastModifiedMs = -1;
    private Map<String, KeyRecord> cache = new LinkedHashMap<>();

    public FileLoader(String filePath) {
        String resolved = filePath != null ? filePath
                : System.getenv().getOrDefault(ENV_AUTH_KEYS_FILE, "api_keys.yaml");
        this.filePath = Path.of(resolved);
    }

    public FileLoader() {
        this(null);
    }

    @Override
    public CompletableFuture<List<KeyRecord>> loadAll() {
        long mtimeMs;
        try {
            mtimeMs = Files.getLastModifiedTime(filePath).toMillis();
        } catch (IOException e) {
            return CompletableFuture.completedFuture(List.of());
        }

        if (mtimeMs != lastModifiedMs || cache.isEmpty()) {
            List<KeyRecord> records = parseFile();
            Map<String, KeyRecord> newCache = new LinkedHashMap<>();
            for (KeyRecord record : records) {
                newCache.put(record.keyId(), record);
            }
            cache = newCache;
            lastModifiedMs = mtimeMs;
        }

        return CompletableFuture.completedFuture(List.copyOf(cache.values()));
    }

    @Override
    public CompletableFuture<Optional<KeyRecord>> loadOne(String keyId) {
        return loadAll().thenApply(ignored -> Optional.ofNullable(cache.get(keyId)));
    }

    private List<KeyRecord> parseFile() {
        JsonNode root;
        try {
            root = JSON.readTree(Files.readString(filePath));
        } catch (Exception e) {
            return List.of();
        }

        List<JsonNode> items = new ArrayList<>();
        if (root.isArray()) {
            root.forEach(items::add);
        } else if (root.isObject() && root.has("keys") && root.get("keys").isArray()) {
            root.get("keys").forEach(items::add);
        } else {
            return List.of();
        }

        List<KeyRecord> records = new ArrayList<>();
        for (JsonNode item : items) {
            try {
                records.add(itemToRecord(item));
            } catch (Exception e) {
                // invalid record, skipped (same as the Python/Node ports)
            }
        }
        return records;
    }

    @SuppressWarnings("unchecked")
    private KeyRecord itemToRecord(JsonNode item) {
        Map<String, Object> map = JSON.convertValue(item, Map.class);
        if (map.get("raw_key") instanceof String rawKey && map.get("key_id") == null) {
            map = new LinkedHashMap<>(map);
            map.remove("raw_key");
            map.put("key_id", ApiKeyCrypto.hashKey(rawKey));
        }
        return KeyRecord.fromDict(map);
    }

    @Override
    public CompletableFuture<Void> close() {
        return CompletableFuture.completedFuture(null);
    }
}
