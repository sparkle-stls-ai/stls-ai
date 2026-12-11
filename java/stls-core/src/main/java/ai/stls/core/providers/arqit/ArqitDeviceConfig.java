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
    /**
     * Bare domain (no scheme, no per-service subdomain — e.g.
     * {@code "ska.quantum.cloud"}), shared by Authentication/
     * Provisioning/Policy/Peering since Arqit SDK 26.06. Replaces the
     * five separate per-service URL fields this config had before
     * that SDK version (each service's subdomain and scheme are now
     * resolved internally from this plus {@link #useTls}) — see the
     * official example's {@code Config.DOMAIN_NAME} /
     * {@code MainProcessor.domainName}.
     */
    public String domainName;
    public boolean useTls = true;
    /**
     * Unused by the SERVER role in practice (a receiver doesn't dial
     * out), but a previously-verified-working real-cloud Java
     * integration never leaves these two null/0 even on the receiver
     * side — defaulted rather than left at Java's own null/0 default
     * for the same reason (see {@link KeyProviderServerArqit}'s own
     * {@code PeeringClientConfig} construction).
     */
    public String socketReceiverIpAddress = "localhost";
    public int socketReceiverPort = 8443;
    public int socketListeningPort;
    /**
     * {@code PeeringClientConfig}'s own socket-timeout parameter — in
     * seconds, not milliseconds, despite this field's own name (kept
     * for JSON-schema stability; corrected after comparing against a
     * previously-verified-working real-cloud Java integration, which
     * hardcodes a small value here, not a millisecond-scale one).
     */
    public int socketTimeoutMs = 10;
    /** Must be a valid {@code java.security.MessageDigest} algorithm name (hyphenated), not "SHA256". */
    public String hashFunction = "SHA-256";
    public String[] supportedHashFunctions = {"SHA-256", "SHA-512"};
    public long httpRequestTimeoutMs = 30_000L;
    /** New in SDK 26.06 — separate connect timeout alongside the request one, all four config classes now take both. */
    public long httpConnectionTimeoutMs = 10_000L;
    public long expiryTimeToleranceMs = 60_000L;
    /**
     * ECDH curve for bilocation key agreement: "NoECDH" | "P256" | "P384" | "P521".
     * Defaults to "NoECDH", matching a previously-verified-working
     * real-cloud Java integration — not independently confirmed
     * whether P256/P384/P521 also work, just not assumed by default.
     */
    public String curve = "NoECDH";

    public static ArqitDeviceConfig fromFile(Path path) throws IOException {
        return MAPPER.readValue(Files.readString(path), ArqitDeviceConfig.class);
    }
}
