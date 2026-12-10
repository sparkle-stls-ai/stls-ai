package ai.stls.core.providers.arqit;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Device/cluster configuration for the real Arqit Java SDK, read from a
 * local JSON file (never committed to this repository — see root
 * .gitignore and README.md "Arqit SDK setup").
 *
 * <p>Unlike python/stls-core's {@code QCConfig} (Arqit's own Python
 * convenience class, a single object backing every SDK component), the
 * real Java SDK has no equivalent aggregate: each client needs its own
 * {@code *ClientConfig} built from scratch (see
 * {@link KeyProviderClientArqit}/{@link KeyProviderServerArqit}). This
 * class is this port's own minimal schema — not a copy of Arqit's own
 * {@code Config.java} (the example CLI app's config POJO, which also
 * carries registration-only fields this port doesn't need, since
 * device registration is assumed to already be done out-of-band, same
 * scope as {@code KeyProviderClientArqitPy}/{@code KeyProviderServerArqitPy}
 * in python/stls-core's {@code stls_core_providers_arqit_py.py}) —
 * just enough fields to build an {@code AuthenticationClientConfig}, a
 * {@code ProvisioningClientConfig}, a {@code PeeringClientConfig} and
 * (server role only) a {@code PolicyClientConfig}.
 *
 * <p>Only the "socket" transport is wired by the providers that consume
 * this config; MQTT peering (the real SDK also supports it) is a
 * deliberate gap in this increment, same spirit as this package's
 * other documented gaps (SSL client certs, device registration).
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public final class ArqitDeviceConfig {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    public String deviceMetadataFilepath;
    public String devicePolicyFilepath;
    public String region;
    public String authenticationApiUrl;
    public String userAuthenticationApiUrl;
    public String provisioningApiUrl;
    public String policyApiUrl;
    public String dsccApiOverrideUrl;
    public String socketReceiverIpAddress;
    public int socketReceiverPort;
    public int socketListeningPort;
    public int socketTimeoutMs = 30_000;
    public String hashFunction = "SHA256";
    public String[] supportedHashFunctions = {"SHA256"};
    public long httpRequestTimeoutMs = 30_000L;
    public long expiryTimeToleranceMs = 60_000L;
    /** ECDH curve for bilocation key agreement: "NoECDH" | "P256" | "P384" | "P521". */
    public String curve = "P256";

    public static ArqitDeviceConfig fromFile(Path path) throws IOException {
        return MAPPER.readValue(Files.readString(path), ArqitDeviceConfig.class);
    }
}
