package ai.stls.core.auth;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Optional;
import java.util.concurrent.ExecutionException;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Real-database verification of {@link PostgresLoader}, skipped unless
 * {@code AUTH_PG_DSN} is set — same gating pattern as
 * {@code ArqitRealCloudEndToEndTest}. Nothing here runs by default in
 * CI; it only runs against an explicitly-provisioned Postgres instance.
 *
 * <p>Expects the {@code sf_api_keys} table (see {@link PostgresLoader}'s
 * Javadoc for the schema) pre-populated with three rows:
 * <ul>
 *   <li>{@code key-java-pg-1} — client-a, scopes {read, write},
 *       endpoints {/stls/handshake, /stls/pqc/handshake}, no expiry,
 *       not revoked, metadata {@code {"env": "test"}}.</li>
 *   <li>{@code key-java-pg-2} — client-b, scopes {read}, endpoints
 *       {/stls/handshake}, expires in 1 hour, not revoked.</li>
 *   <li>{@code key-java-pg-revoked} — revoked = true; must never be
 *       returned by {@code loadAll()}/{@code loadOne()}.</li>
 * </ul>
 *
 * This closes a gap flagged in {@code PostgresLoader}'s own Javadoc
 * ("not verified against a real PostgreSQL instance") — confirms the
 * JDBC SQL and the row-to-{@link KeyRecord} conversion (TEXT[] array
 * columns, JSONB metadata, TIMESTAMPTZ expiry, the {@code revoked}
 * filter) actually work against a real server, not just compile.
 */
final class PostgresLoaderRealDbTest {

    private static String dsn() {
        return System.getenv("AUTH_PG_DSN");
    }

    @Test
    void loadAllReturnsOnlyNonRevokedRowsWithCorrectFields() throws ExecutionException, InterruptedException {
        Assumptions.assumeTrue(dsn() != null && !dsn().isBlank(),
                "AUTH_PG_DSN not set — skipping real-database PostgresLoader test");

        PostgresLoader loader = new PostgresLoader(PostgresLoaderOptions.of().withDsn(dsn()));
        try {
            List<KeyRecord> records = loader.loadAll().get();

            assertTrue(records.stream().noneMatch(r -> r.keyId().equals("key-java-pg-revoked")),
                    "revoked row must be filtered out by loadAll()");

            KeyRecord key1 = records.stream()
                    .filter(r -> r.keyId().equals("key-java-pg-1"))
                    .findFirst()
                    .orElseThrow(() -> new AssertionError("key-java-pg-1 not found in loadAll() results"));
            assertEquals("client-a", key1.clientId());
            assertEquals(List.of("read", "write"), key1.scopes());
            assertEquals(List.of("/stls/handshake", "/stls/pqc/handshake"), key1.endpoints());
            assertEquals(null, key1.expiresAt());
            assertEquals("java PostgresLoader real-db test", key1.description());
            assertEquals("test", key1.metadata().get("env"));

            KeyRecord key2 = records.stream()
                    .filter(r -> r.keyId().equals("key-java-pg-2"))
                    .findFirst()
                    .orElseThrow(() -> new AssertionError("key-java-pg-2 not found in loadAll() results"));
            assertEquals("client-b", key2.clientId());
            assertTrue(key2.expiresAt() != null && key2.expiresAt().isAfter(java.time.Instant.now()),
                    "key-java-pg-2 should have a future expiresAt");
        } finally {
            loader.close().get();
        }
    }

    @Test
    void loadOneReturnsEmptyForRevokedAndUnknownKeys() throws ExecutionException, InterruptedException {
        Assumptions.assumeTrue(dsn() != null && !dsn().isBlank(),
                "AUTH_PG_DSN not set — skipping real-database PostgresLoader test");

        PostgresLoader loader = new PostgresLoader(PostgresLoaderOptions.of().withDsn(dsn()));
        try {
            Optional<KeyRecord> revoked = loader.loadOne("key-java-pg-revoked").get();
            assertFalse(revoked.isPresent(), "loadOne() must not return a revoked key");

            Optional<KeyRecord> unknown = loader.loadOne("key-does-not-exist").get();
            assertFalse(unknown.isPresent());

            Optional<KeyRecord> present = loader.loadOne("key-java-pg-1").get();
            assertTrue(present.isPresent());
            assertEquals("client-a", present.get().clientId());
        } finally {
            loader.close().get();
        }
    }
}
