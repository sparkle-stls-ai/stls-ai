/**
 * The Arqit SKA-Platform™ key provider — native, unlike node/stls-core's
 * providers/arqit-sidecar.ts (Node has no native Arqit SDK, so it bridges
 * to the Python arqit_py provider through a sidecar process — see
 * python/stls-core/sidecar/). A Java/Kotlin SDK exists
 * (uk.arqit.device.* — registration, provisioning, peering, monitoring,
 * common), so this is the first stls-core port able to reach Arqit
 * without a sidecar.
 *
 * <p><b>Key-store layer</b> — fully self-contained and testable with no
 * real Arqit cloud or SDK dependency, port of python/stls-core's
 * {@code stls_core_providers_keystore.py}:
 * <ul>
 *   <li>{@link ai.stls.core.providers.arqit.ArqitKeyStore} — the common
 *       interface, plus {@link ai.stls.core.providers.arqit.InMemoryArqitKeyStore}
 *       (single-process, dev/test) and
 *       {@link ai.stls.core.providers.arqit.RedisArqitKeyStore}
 *       (multi-instance, Cloud Run/GKE — built on Lettuce, same
 *       {@code stls:ks:{ns}:...} wire layout as Python/Node, optional
 *       {@code STLS_CORE_ATREST_KEY} sealing, and the device-level
 *       owner lock from python/stls-core issue #38).</li>
 *   <li>{@link ai.stls.core.providers.arqit.ArqitKeyStoreFactory} —
 *       selects the backend via {@code KEY_STORE_BACKEND}.</li>
 *   <li>{@link ai.stls.core.providers.arqit.KeySessionProviderArqit} —
 *       the {@code KeySessionProvider} that waits for a key from
 *       peering and serves it to a handshake; port of
 *       {@code KeySessionProviderArqitPy} from
 *       {@code stls_core_providers_arqit_py.py}. Blocking by
 *       construction (bridged to {@code CompletableFuture} via its own
 *       daemon executor, mirroring Python's
 *       {@code loop.run_in_executor()}), with the same FIFO +
 *       hint-kid + per-instance-lock protocol against concurrent
 *       handshakes on one long-running server instance.</li>
 * </ul>
 *
 * <p><b>SDK-calling provider</b> — talks to the real Arqit Java SDK
 * (uk.arqit.device.*) in-process, port of python/stls-core's
 * {@code KeyProviderClientArqitPy}/{@code KeyProviderServerArqitPy}/
 * {@code KeyProviderArqitPy} in {@code stls_core_providers_arqit_py.py}:
 * <ul>
 *   <li>{@link ai.stls.core.providers.arqit.ArqitDeviceConfig} — this
 *       port's own minimal JSON config schema (not a copy of Arqit's
 *       own example {@code Config.java}; see its Javadoc) — never
 *       committed to this repository, same as the SDK jars themselves
 *       and {@code arqit_wheels/} in python/stls-core.</li>
 *   <li>{@link ai.stls.core.providers.arqit.ArqitKeyNotifier} — the
 *       SDK's {@code IKeyNotifier} callback adapter, feeding negotiated
 *       bilocation keys into an {@code ArqitKeyStore}.</li>
 *   <li>{@code KeyProviderClientArqit} (initiator) /
 *       {@code KeyProviderServerArqit} (receiver) — authenticate, wire
 *       the reprovisioning fallback, and run peering in a dedicated
 *       daemon thread, same shape as the Python originals. Device
 *       <b>registration is out of scope here too</b> — assumed already
 *       done out-of-band against the same Arqit account/cluster used
 *       by python/stls-core's {@code arqit_py} provider, exactly
 *       matching the Python originals' own scope (neither of them
 *       calls {@code RegistrationClient} either).</li>
 *   <li>{@link ai.stls.core.providers.arqit.KeyProviderArqit} — the
 *       {@code KeyProvider}, selected via {@code KEY_PROVIDER_NAME=arqit};
 *       config path from {@code options.configPath} or
 *       {@code ARQIT_CLIENT_CONFIG}/{@code ARQIT_SERVER_CONFIG}
 *       (deliberately not {@code ARQIT_PY_*}, Python's own env var
 *       names — this provider isn't a sidecar, so reusing a
 *       Python-specific name would be misleading).</li>
 *   <li>{@link ai.stls.core.providers.arqit.ArqitProviderSupport}'s
 *       {@code START_LOCK} — process-wide {@code start()}
 *       serialization, carried forward by analogy from
 *       python/stls-core's confirmed-by-reproduction
 *       {@code _ARQIT_PY_START_LOCK} (see its Javadoc for why this
 *       exact hazard isn't independently confirmed for the real Java
 *       SDK, and why the lock is kept anyway).</li>
 * </ul>
 *
 * <p><b>Deliberate gaps in this increment</b> (same spirit as this
 * port's other documented, scoped-out pieces):
 * <ul>
 *   <li><b>MQTT transport</b> — the real SDK also supports
 *       {@code MqttInitiatorClient}/{@code MqttReceiverClient}; only
 *       "socket" is wired here. {@code KeyProviderClientArqit}/
 *       {@code KeyProviderServerArqit} reject any other transport
 *       value explicitly rather than silently ignoring it.</li>
 *   <li><b>SSL client certs for peering</b> — {@code PeeringClientConfig}'s
 *       {@code SSLContext} parameter is always {@code null} here; the
 *       SDK's own example app wires a hardcoded demo keystore for
 *       this, which isn't appropriate to carry into this port.</li>
 *   <li><b>Live-cloud verification</b> — none of this increment's new
 *       code has been exercised against a real Arqit device/cloud
 *       session (compiled and unit-tested against the real SDK's
 *       class/method signatures only, same caveat as
 *       {@code ai.stls.core.auth.PostgresLoader}'s "not verified
 *       against a real Postgres"). The process-wide
 *       {@code DeviceMetadata}-singleton/{@code AuthenticationClient}
 *       deadlock python/stls-core's own provider needed several rounds
 *       of real-cloud debugging to find (see
 *       {@code _ARQIT_PY_START_LOCK}'s comment in
 *       {@code stls_core_providers_arqit_py.py} and python/stls-core
 *       issue #38) may or may not reproduce identically against the
 *       real Java SDK — {@code ArqitProviderSupport} carries the same
 *       precaution forward regardless.</li>
 * </ul>
 */
package ai.stls.core.providers.arqit;
