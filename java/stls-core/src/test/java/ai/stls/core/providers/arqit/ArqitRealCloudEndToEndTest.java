package ai.stls.core.providers.arqit;

import ai.stls.core.providers.KeySessionProvider;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * End-to-end test against the real Arqit SKA-Platform cloud — SKIPPED
 * unless {@code ARQIT_CLIENT_CONFIG} and {@code ARQIT_SERVER_CONFIG}
 * both point at real, already-provisioned {@link ArqitDeviceConfig}
 * JSON files (see {@code java/stls-core/arqit_sdk/notes.txt}, local
 * and gitignored, for how to provision a throwaway device pair under
 * the same Arqit account {@code arqit_py} uses). Never runs in CI or
 * on a machine without real Arqit devices — this is deliberate, not
 * an oversight; device registration itself stays out of scope for
 * this package (see this package's {@code package-info.java}).
 *
 * <p><b>Run in isolation, not alongside the rest of the suite:</b> the
 * real Arqit SDK jars are only added to the test runtime classpath
 * (see {@code build.gradle.kts}) when these same two environment
 * variables are set — otherwise every other test in this module would
 * risk the BouncyCastle-shadowing regression documented there. e.g.:
 * <pre>
 * ARQIT_CLIENT_CONFIG=.../client_config.json \
 * ARQIT_SERVER_CONFIG=.../server_config.json \
 *   ./gradlew test --tests ArqitRealCloudEndToEndTest
 * </pre>
 *
 * <p>The SERVER side never resolves blind (never calls
 * {@code getSessionKeyIdentifier(null)}) — only via the exact
 * {@code hintKid} the CLIENT handed it, mirroring how the real,
 * not-yet-ported handshake layer is meant to use
 * {@link KeySessionProvider}. This matters in practice, not just in
 * principle: {@link InMemoryArqitKeyStore#waitForNewKey} only tracks
 * the single most-recently-added key, not a true FIFO, and a real
 * cloud session delivers up to 10 P2P keys within well under a
 * second. Two independent blind polls (tried first, 2026-12-10) race
 * each other and disagree; a SECOND blind poll from the same side
 * (also tried) times out outright, since nothing new arrives after
 * the initial burst and the store's single "last key" pointer was
 * already consumed by the first poll — a pre-existing limitation
 * shared identically by the Python original, not introduced here.
 * One round, with the server always resolving via hintKid, is both
 * sufficient to confirm the fix and immune to that limitation.
 */
final class ArqitRealCloudEndToEndTest {

    private static Path clientConfigPath;
    private static Path serverConfigPath;

    @BeforeAll
    static void checkPrerequisites() {
        String clientConfig = System.getenv("ARQIT_CLIENT_CONFIG");
        String serverConfig = System.getenv("ARQIT_SERVER_CONFIG");
        Assumptions.assumeTrue(clientConfig != null && serverConfig != null,
                "ARQIT_CLIENT_CONFIG/ARQIT_SERVER_CONFIG not set -- skipping real-cloud test "
                        + "(see java/stls-core/arqit_sdk/notes.txt)");
        clientConfigPath = Path.of(clientConfig);
        serverConfigPath = Path.of(serverConfig);
        Assumptions.assumeTrue(Files.exists(clientConfigPath) && Files.exists(serverConfigPath),
                "ARQIT_CLIENT_CONFIG/ARQIT_SERVER_CONFIG point at files that don't exist -- skipping");
    }

    @Test
    @Timeout(value = 90, unit = TimeUnit.SECONDS)
    void p2pSessionKeyAgreesEndToEnd() throws Exception {
        KeyProviderServerArqit server = new KeyProviderServerArqit(serverConfigPath, "socket");
        server.start().get();
        try {
            KeySessionProvider serverSession = server.createProviderSession();

            KeyProviderClientArqit client = new KeyProviderClientArqit(clientConfigPath, "socket");
            client.start().get();
            try {
                KeySessionProvider clientSession = client.createProviderSession();

                // Round 1: the client resolves its own first P2P
                // session key blind (as a real handshake's initiator
                // would), then hands that exact kid to the server via
                // hintKid -- the server never guesses.
                String clientKid1 = clientSession.getSessionKeyIdentifier(null).get();
                byte[] clientKey1 = clientSession.getSessionKeyData(clientKid1).get();
                String serverKid1 = serverSession.getSessionKeyIdentifier(clientKid1).get();
                byte[] serverKey1 = serverSession.getSessionKeyData(serverKid1).get();
                assertEquals(clientKid1, serverKid1, "server must resolve the exact kid the client handed it");
                assertArrayEquals(sha256(clientKey1), sha256(serverKey1),
                        "round 1 (P2P) key must be identical on both sides");
            } finally {
                client.stop().get();
            }
        } finally {
            server.stop().get();
        }
    }

    private static byte[] sha256(byte[] data) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(data);
    }
}
