package ai.stls.core.auth;

import com.fasterxml.jackson.databind.ObjectMapper;

import java.sql.Array;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.atomic.AtomicInteger;

import static ai.stls.core.StlsCoreConstants.ENV_AUTH_PG_DSN;

/**
 * Port of PostgresLoader from python/stls-core's
 * stls_core_auth_loaders.py / node/stls-core's auth/loaders-postgres.ts.
 *
 * <p>Expected table schema (identical to the Python/Node ports):
 *
 * <pre>{@code
 *   CREATE TABLE sf_api_keys (
 *       key_id      TEXT        PRIMARY KEY,
 *       client_id   TEXT        NOT NULL,
 *       scopes      TEXT[]      DEFAULT '{}',
 *       endpoints   TEXT[]      DEFAULT '{}',
 *       expires_at  TIMESTAMPTZ,
 *       created_at  TIMESTAMPTZ DEFAULT now(),
 *       revoked     BOOLEAN     DEFAULT false,
 *       description TEXT        DEFAULT '',
 *       metadata    JSONB       DEFAULT '{}'
 *   );
 * }</pre>
 *
 * <p>The loader automatically filters out rows with {@code revoked = true}.
 * Actual revocation is handled by {@link RedisKeyCache} (the
 * {@code stls:revoked} SET), not here.
 *
 * <p>Uses the JDBC driver ({@code org.postgresql:postgresql}) directly,
 * via a small internal bounded connection pool, rather than Python's
 * lazily-imported {@code asyncpg} or Node's dynamically-imported {@code
 * pg} — Java has no equivalent of "import only if the optional package
 * happens to be installed" without reflection, so this port pulls the
 * JDBC driver in eagerly as a normal dependency (same simplification
 * this port already made for Lettuce/Redis). Blocking JDBC calls run on
 * a small dedicated executor (sized to {@code maxPoolSize}), never on
 * the caller's own thread, keeping the {@code CompletableFuture}-based
 * API non-blocking from the caller's point of view.
 *
 * <p>Verified against a real PostgreSQL instance by
 * {@code PostgresLoaderRealDbTest} (skipped unless {@code AUTH_PG_DSN}
 * is set) — the JDBC SQL and the row-to-{@link KeyRecord} conversion
 * ({@code TEXT[]} array columns, {@code JSONB} metadata, {@code
 * TIMESTAMPTZ} expiry, the {@code revoked} filter) all confirmed to
 * round-trip correctly, not just compile. Python's and Node's own
 * {@code PostgresLoader}/{@code loaders-postgres.ts} have not had the
 * same verification yet.
 */
public final class PostgresLoader implements ApiKeyLoader {

    public static final String DEFAULT_TABLE = "sf_api_keys";

    private static final ObjectMapper JSON = new ObjectMapper();

    private final String dsn;
    private final int maxPoolSize;
    private final String table;

    private final BlockingQueue<Connection> idle = new LinkedBlockingQueue<>();
    private final AtomicInteger created = new AtomicInteger(0);
    private final ExecutorService executor;
    private volatile boolean closed = false;

    public PostgresLoader(PostgresLoaderOptions options) {
        this.dsn = options.dsn() != null ? options.dsn()
                : System.getenv().getOrDefault(ENV_AUTH_PG_DSN, "");
        this.maxPoolSize = options.maxPoolSize() != null ? options.maxPoolSize() : 5;
        this.table = options.table() != null ? options.table()
                : System.getenv().getOrDefault("SF_API_KEYS_TABLE", DEFAULT_TABLE);
        this.executor = Executors.newFixedThreadPool(Math.max(1, this.maxPoolSize), runnable -> {
            Thread thread = new Thread(runnable, "stls-postgres-loader");
            thread.setDaemon(true);
            return thread;
        });
    }

    public PostgresLoader() {
        this(PostgresLoaderOptions.of());
    }

    // ---- Pool -----------------------------------------------------------------

    private Connection borrowConnection() throws SQLException {
        if (dsn.isEmpty()) {
            throw new SQLException("PostgresLoader: " + ENV_AUTH_PG_DSN + " is not configured.");
        }
        Connection conn = idle.poll();
        if (conn != null) {
            return conn;
        }
        if (created.incrementAndGet() <= maxPoolSize) {
            return DriverManager.getConnection(dsn);
        }
        created.decrementAndGet();
        try {
            return idle.take(); // at capacity: block until a pooled connection is returned
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new SQLException("interrupted while waiting for a pooled connection", e);
        }
    }

    private void returnConnection(Connection conn) {
        if (closed) {
            closeQuietly(conn);
            return;
        }
        idle.offer(conn);
    }

    @Override
    public CompletableFuture<Void> close() {
        closed = true;
        return CompletableFuture
                .runAsync(() -> {
                    Connection conn;
                    while ((conn = idle.poll()) != null) {
                        closeQuietly(conn);
                    }
                }, executor)
                .whenComplete((v, e) -> executor.shutdown());
    }

    // ---- ApiKeyLoader impl ------------------------------------------------------

    @Override
    public CompletableFuture<List<KeyRecord>> loadAll() {
        return CompletableFuture.supplyAsync(() -> {
            Connection conn;
            try {
                conn = borrowConnection();
            } catch (SQLException e) {
                return List.<KeyRecord>of(); // best-effort: source temporarily unavailable -> empty list
            }
            try (PreparedStatement stmt = conn.prepareStatement(
                    "SELECT key_id, client_id, scopes, endpoints, expires_at, created_at, description, metadata "
                            + "FROM " + table + " WHERE revoked = false ORDER BY created_at DESC")) {
                List<KeyRecord> records = new ArrayList<>();
                try (ResultSet rs = stmt.executeQuery()) {
                    while (rs.next()) {
                        records.add(rowToRecord(rs));
                    }
                }
                return records;
            } catch (SQLException e) {
                return List.<KeyRecord>of();
            } finally {
                returnConnection(conn);
            }
        }, executor);
    }

    @Override
    public CompletableFuture<Optional<KeyRecord>> loadOne(String keyId) {
        return CompletableFuture.supplyAsync(() -> {
            Connection conn;
            try {
                conn = borrowConnection();
            } catch (SQLException e) {
                return Optional.<KeyRecord>empty();
            }
            try (PreparedStatement stmt = conn.prepareStatement(
                    "SELECT key_id, client_id, scopes, endpoints, expires_at, created_at, description, metadata "
                            + "FROM " + table + " WHERE key_id = ? AND revoked = false")) {
                stmt.setString(1, keyId);
                try (ResultSet rs = stmt.executeQuery()) {
                    if (!rs.next()) {
                        return Optional.<KeyRecord>empty();
                    }
                    return Optional.of(rowToRecord(rs));
                }
            } catch (SQLException e) {
                return Optional.<KeyRecord>empty();
            } finally {
                returnConnection(conn);
            }
        }, executor);
    }

    // ---- Row -> KeyRecord conversion ---------------------------------------------

    private KeyRecord rowToRecord(ResultSet rs) throws SQLException {
        Timestamp expiresAtTs = rs.getTimestamp("expires_at");
        Timestamp createdAtTs = rs.getTimestamp("created_at");
        Instant createdAt = createdAtTs != null ? createdAtTs.toInstant() : Instant.now();
        String description = rs.getString("description");
        Map<String, Object> metadata = parseMetadata(rs.getString("metadata"));

        return KeyRecord.of(rs.getString("key_id"), rs.getString("client_id"))
                .withScopes(stringArray(rs.getArray("scopes")))
                .withEndpoints(stringArray(rs.getArray("endpoints")))
                .withExpiresAt(expiresAtTs != null ? expiresAtTs.toInstant() : null)
                .withCreatedAt(createdAt)
                .withDescription(description != null ? description : "")
                .withMetadata(metadata);
    }

    private static List<String> stringArray(Array sqlArray) throws SQLException {
        if (sqlArray == null) {
            return List.of();
        }
        Object[] raw = (Object[]) sqlArray.getArray();
        List<String> result = new ArrayList<>(raw.length);
        for (Object element : raw) {
            result.add((String) element);
        }
        return result;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> parseMetadata(String json) {
        if (json == null || json.isEmpty()) {
            return Map.of();
        }
        try {
            return JSON.readValue(json, Map.class);
        } catch (Exception e) {
            return Map.of();
        }
    }

    private static void closeQuietly(Connection conn) {
        try {
            conn.close();
        } catch (SQLException ignored) {
            // best-effort
        }
    }
}
