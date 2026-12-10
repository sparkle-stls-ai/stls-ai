package ai.stls.core.auth;

import java.util.List;

/**
 * Options for {@link ApiKeyLoaderFactory#create}. Port of the TS
 * {@code CreateLoaderOptions} interface (auth/loaders.ts).
 */
public record CreateLoaderOptions(
        List<KeyRecord> records,
        String path,
        String dsn,
        Integer maxPoolSize,
        String table) {

    public static CreateLoaderOptions of() {
        return new CreateLoaderOptions(List.of(), null, null, null, null);
    }

    public CreateLoaderOptions withRecords(List<KeyRecord> records) {
        return new CreateLoaderOptions(List.copyOf(records), path, dsn, maxPoolSize, table);
    }

    public CreateLoaderOptions withPath(String path) {
        return new CreateLoaderOptions(records, path, dsn, maxPoolSize, table);
    }

    public CreateLoaderOptions withDsn(String dsn) {
        return new CreateLoaderOptions(records, path, dsn, maxPoolSize, table);
    }

    public CreateLoaderOptions withMaxPoolSize(int maxPoolSize) {
        return new CreateLoaderOptions(records, path, dsn, maxPoolSize, table);
    }

    public CreateLoaderOptions withTable(String table) {
        return new CreateLoaderOptions(records, path, dsn, maxPoolSize, table);
    }
}
