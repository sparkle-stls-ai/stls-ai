package ai.stls.core.auth;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Java mirror of the FileLoader portion of node/stls-core's
 * tests/auth.smoke.ts — JSON only here (no YAML, see FileLoader's own
 * class Javadoc for the documented divergence).
 */
class FileLoaderTest {

    @Test
    void readsFlatJsonArrayWithRawKey(@TempDir Path dir) throws Exception {
        Path file = dir.resolve("keys.json");
        Files.writeString(file, "[{\"raw_key\": \"file-key-json\", \"client_id\": \"agent-json\", \"scopes\": [\"secure-a2a\"]}]");

        FileLoader loader = new FileLoader(file.toString());
        List<KeyRecord> records = loader.loadAll().join();
        assertEquals(1, records.size());
        assertEquals("agent-json", records.get(0).clientId());
        assertEquals(ApiKeyCrypto.hashKey("file-key-json"), records.get(0).keyId());
    }

    @Test
    void readsObjectWithKeysArray(@TempDir Path dir) throws Exception {
        Path file = dir.resolve("keys.json");
        Files.writeString(file,
                "{\"keys\": [{\"key_id\": \"abc123\", \"client_id\": \"agent-obj\", \"scopes\": [\"secure-a2a\"]}]}");

        FileLoader loader = new FileLoader(file.toString());
        List<KeyRecord> records = loader.loadAll().join();
        assertEquals(1, records.size());
        assertEquals("agent-obj", records.get(0).clientId());
        assertEquals("abc123", records.get(0).keyId());
    }

    @Test
    void reloadsWhenFileMtimeChanges(@TempDir Path dir) throws Exception {
        Path file = dir.resolve("keys.json");
        Files.writeString(file, "[{\"key_id\": \"k1\", \"client_id\": \"agent-1\"}]");

        FileLoader loader = new FileLoader(file.toString());
        assertEquals(1, loader.loadAll().join().size());

        Thread.sleep(1100); // ensure a different second-granularity mtime on some filesystems
        Files.writeString(file, "[{\"key_id\": \"k1\", \"client_id\": \"agent-1\"}, {\"key_id\": \"k2\", \"client_id\": \"agent-2\"}]");
        assertEquals(2, loader.loadAll().join().size());
    }

    @Test
    void invalidJsonYieldsEmptyList(@TempDir Path dir) throws Exception {
        Path file = dir.resolve("broken.json");
        Files.writeString(file, "not valid json {{{");

        FileLoader loader = new FileLoader(file.toString());
        assertTrue(loader.loadAll().join().isEmpty());
    }

    @Test
    void missingFileYieldsEmptyList(@TempDir Path dir) {
        Path file = dir.resolve("does-not-exist.json");
        FileLoader loader = new FileLoader(file.toString());
        assertTrue(loader.loadAll().join().isEmpty());
    }

    @Test
    void loadOneFindsAKnownKeyId(@TempDir Path dir) throws Exception {
        Path file = dir.resolve("keys.json");
        Files.writeString(file, "[{\"key_id\": \"k1\", \"client_id\": \"agent-1\"}]");

        FileLoader loader = new FileLoader(file.toString());
        assertTrue(loader.loadOne("k1").join().isPresent());
        assertTrue(loader.loadOne("missing").join().isEmpty());
    }
}
