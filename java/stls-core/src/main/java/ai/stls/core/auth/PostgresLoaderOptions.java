package ai.stls.core.auth;

/**
 * Options for {@link PostgresLoader}. Port of the TS
 * {@code PostgresLoaderOptions} interface (auth/loaders-postgres.ts).
 */
public record PostgresLoaderOptions(String dsn, Integer maxPoolSize, String table) {

    public static PostgresLoaderOptions of() {
        return new PostgresLoaderOptions(null, null, null);
    }

    public PostgresLoaderOptions withDsn(String dsn) {
        return new PostgresLoaderOptions(dsn, maxPoolSize, table);
    }

    public PostgresLoaderOptions withMaxPoolSize(int maxPoolSize) {
        return new PostgresLoaderOptions(dsn, maxPoolSize, table);
    }

    public PostgresLoaderOptions withTable(String table) {
        return new PostgresLoaderOptions(dsn, maxPoolSize, table);
    }
}
