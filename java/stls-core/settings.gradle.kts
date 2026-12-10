plugins {
    // Lets the `java.toolchain` block in build.gradle.kts auto-download a
    // JDK 17 when none is installed locally, instead of failing the build
    // (see https://docs.gradle.org/current/userguide/toolchains.html).
    id("org.gradle.toolchains.foojay-resolver-convention") version "0.8.0"
}

rootProject.name = "stls-core"
