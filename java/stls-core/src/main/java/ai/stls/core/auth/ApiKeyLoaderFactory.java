package ai.stls.core.auth;

import java.util.Locale;

import static ai.stls.core.StlsCoreConstants.ENV_AUTH_LOADER_BACKEND;

/**
 * Selects and instantiates the right {@link ApiKeyLoader}. Port of the
 * TS {@code createLoader()} free function (auth/loaders.ts).
 */
public final class ApiKeyLoaderFactory {

    private ApiKeyLoaderFactory() {
    }

    /** Default: env {@code AUTH_LOADER_BACKEND}, fallback {@code "static"}. */
    public static ApiKeyLoader create(String backend, CreateLoaderOptions options) {
        String resolved = (backend != null ? backend
                : System.getenv().getOrDefault(ENV_AUTH_LOADER_BACKEND, "static"))
                .trim().toLowerCase(Locale.ROOT);

        if (resolved.equals("static")) {
            return new StaticLoader(options.records() != null ? options.records() : java.util.List.of());
        }

        if (resolved.equals("file")) {
            return new FileLoader(options.path());
        }

        if (resolved.equals("postgres")) {
            // PostgresLoader's JDBC pool is created lazily (first query) —
            // constructing it here does not require a reachable database
            // until loadAll()/loadOne() is actually called.
            return new PostgresLoader(PostgresLoaderOptions.of()
                    .withDsn(options.dsn())
                    .withTable(options.table())
                    .withMaxPoolSize(options.maxPoolSize() != null ? options.maxPoolSize() : 5));
        }

        throw new IllegalArgumentException(
                "Unrecognized loader backend: '" + resolved + "'. Valid values: static, file, postgres.");
    }

    public static ApiKeyLoader create() {
        return create(null, CreateLoaderOptions.of());
    }

    public static ApiKeyLoader create(String backend) {
        return create(backend, CreateLoaderOptions.of());
    }
}
