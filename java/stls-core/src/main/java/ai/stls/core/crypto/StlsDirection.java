package ai.stls.core.crypto;

/**
 * Port of the "c2s" | "s2c" | undefined direction argument accepted by
 * python/stls-core's StlsTransport and node/stls-core's StlsTransport
 * (crypto.ts).
 *
 * Unlike those two, invalid-direction is not a reachable runtime state
 * here: Java's enum typing rejects it at compile time, so there is no
 * Java equivalent of their "Invalid direction: ..." runtime check (see
 * node/stls-core/tests/crypto.smoke.ts T19/T23) — there is nothing left
 * to test.
 */
public enum StlsDirection {
    C2S,
    S2C
}
