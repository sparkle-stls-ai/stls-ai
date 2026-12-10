package ai.stls.core.providers.arqit;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * Pure JSON-parsing coverage for {@link ArqitDeviceConfig} — no Arqit
 * SDK classes involved, so unlike most of this package's
 * SDK-dependent files, this always compiles and runs regardless of
 * whether the proprietary jars are present (see build.gradle.kts).
 */
class ArqitDeviceConfigTest {

    @Test
    void readsAllFieldsFromJson(@TempDir Path dir) throws Exception {
        Path file = dir.resolve("client-config.json");
        Files.writeString(file, """
                {
                  "deviceMetadataFilepath": "/tmp/device-metadata.json",
                  "devicePolicyFilepath": "/tmp/device-policy.json",
                  "region": "eu-west-2",
                  "authenticationApiUrl": "https://auth.example.arqit.uk",
                  "userAuthenticationApiUrl": "https://userauth.example.arqit.uk",
                  "provisioningApiUrl": "https://provisioning.example.arqit.uk",
                  "policyApiUrl": "https://policy.example.arqit.uk",
                  "socketReceiverIpAddress": "10.0.0.5",
                  "socketReceiverPort": 9443,
                  "socketListeningPort": 9444,
                  "socketTimeoutMs": 15,
                  "hashFunction": "SHA-384",
                  "supportedHashFunctions": ["SHA-256", "SHA-384"],
                  "httpRequestTimeoutMs": 20000,
                  "expiryTimeToleranceMs": 5000,
                  "curve": "P384"
                }
                """);

        ArqitDeviceConfig config = ArqitDeviceConfig.fromFile(file);

        assertEquals("/tmp/device-metadata.json", config.deviceMetadataFilepath);
        assertEquals("/tmp/device-policy.json", config.devicePolicyFilepath);
        assertEquals("eu-west-2", config.region);
        assertEquals("https://auth.example.arqit.uk", config.authenticationApiUrl);
        assertEquals("https://userauth.example.arqit.uk", config.userAuthenticationApiUrl);
        assertEquals("https://provisioning.example.arqit.uk", config.provisioningApiUrl);
        assertEquals("https://policy.example.arqit.uk", config.policyApiUrl);
        assertEquals("10.0.0.5", config.socketReceiverIpAddress);
        assertEquals(9443, config.socketReceiverPort);
        assertEquals(9444, config.socketListeningPort);
        assertEquals(15, config.socketTimeoutMs);
        assertEquals("SHA-384", config.hashFunction);
        assertArrayEquals(new String[]{"SHA-256", "SHA-384"}, config.supportedHashFunctions);
        assertEquals(20000L, config.httpRequestTimeoutMs);
        assertEquals(5000L, config.expiryTimeToleranceMs);
        assertEquals("P384", config.curve);
    }

    @Test
    void defaultsApplyWhenFieldsAreOmitted(@TempDir Path dir) throws Exception {
        Path file = dir.resolve("minimal-config.json");
        Files.writeString(file, """
                {
                  "deviceMetadataFilepath": "/tmp/device-metadata.json",
                  "region": "eu-west-2",
                  "authenticationApiUrl": "https://auth.example.arqit.uk",
                  "provisioningApiUrl": "https://provisioning.example.arqit.uk",
                  "socketReceiverIpAddress": "10.0.0.5",
                  "socketReceiverPort": 9443,
                  "socketListeningPort": 9444
                }
                """);

        ArqitDeviceConfig config = ArqitDeviceConfig.fromFile(file);

        assertEquals(10, config.socketTimeoutMs);
        assertEquals("SHA-256", config.hashFunction);
        assertArrayEquals(new String[]{"SHA-256", "SHA-512"}, config.supportedHashFunctions);
        assertEquals(30_000L, config.httpRequestTimeoutMs);
        assertEquals(60_000L, config.expiryTimeToleranceMs);
        assertEquals("NoECDH", config.curve);
    }

    @Test
    void serverRoleDefaultsApplyWhenReceiverFieldsAreOmitted(@TempDir Path dir) throws Exception {
        Path file = dir.resolve("server-only-config.json");
        Files.writeString(file, """
                {
                  "deviceMetadataFilepath": "/tmp/device-metadata.json",
                  "devicePolicyFilepath": "/tmp/device-policy.json",
                  "region": "eu-west-2",
                  "authenticationApiUrl": "https://auth.example.arqit.uk",
                  "provisioningApiUrl": "https://provisioning.example.arqit.uk",
                  "policyApiUrl": "https://policy.example.arqit.uk",
                  "socketListeningPort": 9444
                }
                """);

        ArqitDeviceConfig config = ArqitDeviceConfig.fromFile(file);

        assertEquals("localhost", config.socketReceiverIpAddress);
        assertEquals(8443, config.socketReceiverPort);
    }

    @Test
    void unknownFieldsAreIgnored(@TempDir Path dir) throws Exception {
        Path file = dir.resolve("config-with-extra.json");
        Files.writeString(file, """
                {
                  "deviceMetadataFilepath": "/tmp/device-metadata.json",
                  "region": "eu-west-2",
                  "authenticationApiUrl": "https://auth.example.arqit.uk",
                  "provisioningApiUrl": "https://provisioning.example.arqit.uk",
                  "socketReceiverIpAddress": "10.0.0.5",
                  "socketReceiverPort": 9443,
                  "socketListeningPort": 9444,
                  "someFieldThisPortDoesNotUseYet": "whatever"
                }
                """);

        ArqitDeviceConfig config = ArqitDeviceConfig.fromFile(file);
        assertEquals("eu-west-2", config.region);
    }
}
