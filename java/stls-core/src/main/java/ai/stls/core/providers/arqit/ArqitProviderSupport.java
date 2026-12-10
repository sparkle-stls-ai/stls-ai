package ai.stls.core.providers.arqit;

/**
 * Shared state for {@link KeyProviderClientArqit}/{@link KeyProviderServerArqit}.
 *
 * <p>{@link #START_LOCK}: the real Arqit SDK's device-metadata and
 * authentication internals are not confirmed safe against two
 * concurrent {@code start()} calls in this process (client or server,
 * same device or not) — python/stls-core's own {@code arqit_py}
 * provider needed exactly this kind of process-wide serialization
 * after a confirmed deadlock/handshake-failure reproduction against
 * the real cloud (see {@code _ARQIT_PY_START_LOCK} in
 * {@code stls_core_providers_arqit_py.py}). This Java port carries the
 * same precaution forward by analogy — the real Java SDK's internals
 * look more instance-oriented than Python's own from-scratch
 * reimplementation (each {@code AuthenticationClient}/{@code
 * AuthenticationSessionManager} here is a plain instance, not backed
 * by an obviously process-wide singleton the way Python's {@code
 * DeviceMetadata.__instance} is), so this exact hazard is NOT
 * confirmed for the real Java SDK — but serializing {@code start()}
 * process-wide costs little and a false negative here (an actual race
 * against the real cloud) is far more expensive to debug than the
 * cost of this lock.
 */
final class ArqitProviderSupport {

    private ArqitProviderSupport() {
    }

    static final Object START_LOCK = new Object();
}
