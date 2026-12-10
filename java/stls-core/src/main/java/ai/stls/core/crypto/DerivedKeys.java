package ai.stls.core.crypto;

/**
 * The four keys a StlsTransport actually uses, already HKDF-derived from
 * a session key. Letting a caller hold onto these instead of the raw
 * session key — and reconstruct a StlsTransport from them later via
 * {@link StlsTransport#fromDerivedKeys} — means a store sitting between
 * "derive" and "use" (e.g. a Redis-backed session cache) never needs to
 * persist the raw session key at all. See issue #20.
 *
 * Port of DerivedKeys in python/stls-core and node/stls-core (crypto.ts).
 */
public record DerivedKeys(byte[] encAesKey, byte[] decAesKey, byte[] encHmacKey, byte[] decHmacKey) {
}
