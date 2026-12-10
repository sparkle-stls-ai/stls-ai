/**
 * Not yet ported. Target: the Arqit SKA-Platform™ key provider.
 *
 * Unlike node/stls-core's providers/arqit-sidecar.ts (Node has no native
 * Arqit SDK, so it bridges to the Python arqit_py provider through a
 * sidecar process — see python/stls-core/sidecar/), this package is
 * meant to talk to Arqit natively: a Java/Kotlin SDK exists
 * (uk.arqit.device.* — registration, provisioning, peering, monitoring,
 * common), so this will be the first stls-core port able to reach Arqit
 * without a sidecar.
 *
 * Reference for the registration/provisioning/peering flow this needs
 * to drive:
 * - python/stls-core/arqit_utility/ (device_registration.py,
 *   device_provisioning.py, device_peering.py) — gitignored, proprietary,
 *   not in this repository; read it locally if present.
 * - the Arqit SDK's own example app (MainProcessor.java /
 *   SDKComponentFactory.java in its examples/cli-apps/java/), kept
 *   outside this repository — see ../../../../../README.md "Arqit SDK
 *   setup" for where to point Gradle at the local jars.
 *
 * The SDK's RegistrationClient/ProvisioningClient/PeeringClient/
 * AuthenticationSessionManager calls are CompletableFuture-based
 * (*JavaCompat() methods) already, so KeySessionProvider's own
 * CompletableFuture-based interface (ai.stls.core.providers) should
 * map onto them directly, without an extra sidecar process in between.
 */
package ai.stls.core.providers.arqit;
