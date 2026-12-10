plugins {
    id("org.gradle.toolchains.foojay-resolver-convention") version "0.8.0"
}

rootProject.name = "20-server-springboot"

// Composite build: depends directly on java/stls-core's source, the
// same spirit as the Node samples' "stls-core": "file:../../../node/stls-core"
// — no publish/install step, no mavenLocal(). Gradle substitutes any
// "ai.stls:stls-core" dependency below with this included build
// automatically (group+module match java/stls-core's own
// build.gradle.kts / settings.gradle.kts).
includeBuild("../../../java/stls-core")
