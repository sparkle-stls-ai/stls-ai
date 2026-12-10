plugins {
    id("org.gradle.toolchains.foojay-resolver-convention") version "0.8.0"
}

rootProject.name = "20-client-springboot"

// Composite build: depends directly on java/stls-core's source — see
// samples/server/20_server_springboot/settings.gradle.kts for the full
// rationale.
includeBuild("../../../java/stls-core")
