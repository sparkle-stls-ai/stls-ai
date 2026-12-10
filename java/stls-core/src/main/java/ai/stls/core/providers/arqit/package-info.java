/**
 * The Arqit SKA-Platform™ key provider — native, unlike node/stls-core's
 * providers/arqit-sidecar.ts (Node has no native Arqit SDK, so it bridges
 * to the Python arqit_py provider through a sidecar process — see
 * python/stls-core/sidecar/). A Java/Kotlin SDK exists
 * (uk.arqit.device.* — registration, provisioning, peering, monitoring,
 * common), so this is the first stls-core port able to reach Arqit
 * without a sidecar.
 *
 * <p><b>Ported so far</b> — the key-store layer, fully self-contained
 * and testable with no real Arqit cloud or SDK dependency, port of
 * python/stls-core's {@code stls_core_providers_keystore.py}:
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
 * <p><b>Not ported yet</b> — the actual SDK-calling provider
 * ({@code KeyProviderClientArqit}/{@code KeyProviderServerArqit}/
 * {@code KeyProviderArqit}, port of {@code KeyProviderClientArqitPy}/
 * {@code KeyProviderServerArqitPy}/{@code KeyProviderArqitPy}). This is
 * the genuinely big, risky remainder of this package: it needs the
 * real Arqit Java SDK jars on the Gradle classpath (local, gitignored
 * {@code java/stls-core/arqit_sdk/} — see ../../../../../README.md
 * "Arqit SDK setup"), a real device identity config, and a live Arqit
 * cloud session to actually negotiate keys against (peering,
 * authentication, provisioning) — none of which can be exercised by a
 * disposable local JUnit test the way everything else in this port
 * can. python/stls-core's own equivalent
 * ({@code stls_core_providers_arqit_py.py}) required several rounds of
 * real-cloud debugging to get right (a process-wide
 * {@code DeviceMetadata} singleton deadlock under concurrent
 * {@code start()} calls, a FIFO key-delivery ordering race under
 * concurrent handshakes on one server, a device owner-lock to stop two
 * independent processes from authenticating the same device identity
 * at once and locking it out on the real cloud — see the Python file's
 * own comments and python/stls-core issue #38) — expect the same here.
 * Scope this deliberately as its own increment, starting with just
 * registration + key-retrieval against the real cloud, same
 * incremental approach python/node took; do not treat it as a quick
 * follow-on to the key-store layer above.
 *
 * <p>Reference for the registration/provisioning/peering flow this
 * still needs to drive:
 * <ul>
 *   <li>python/stls-core/arqit_utility/ (device_registration.py,
 *       device_provisioning.py, device_peering.py) — gitignored,
 *       proprietary, not in this repository; read it locally if
 *       present.</li>
 *   <li>the Arqit SDK's own example app (MainProcessor.java /
 *       SDKComponentFactory.java in its examples/cli-apps/java/), kept
 *       outside this repository.</li>
 * </ul>
 *
 * <p>The SDK's RegistrationClient/ProvisioningClient/PeeringClient/
 * AuthenticationSessionManager calls are {@code CompletableFuture}-based
 * ({@code *JavaCompat()} methods) already, so
 * {@link ai.stls.core.providers.KeySessionProvider}'s own
 * {@code CompletableFuture}-based interface should map onto them
 * directly, without an extra sidecar process in between.
 */
package ai.stls.core.providers.arqit;
