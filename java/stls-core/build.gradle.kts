plugins {
    `java-library`
    `maven-publish`
}

group = "ai.stls"
version = "0.1.12"
description = "Core cryptographic transport layer for STLS — protocol-agnostic symmetric " +
    "encryption, quantum-safe key providers and API key auth (Java/JVM port of python/stls-core)"

java {
    toolchain {
        languageVersion.set(JavaLanguageVersion.of(17))
    }
    withSourcesJar()
    withJavadocJar()
}

repositories {
    mavenCentral()
}

// Arqit SKA-Platform(tm) Java/Kotlin SDK — proprietary, local jars only.
// Never committed to this repository, same as arqit_wheels/ in
// python/stls-core and python/stls-mcp (see root .gitignore). Place the
// SDK's module jars here yourself; see README.md "Arqit SDK setup".
// fileTree() over a directory that doesn't exist yet yields an empty
// collection rather than an error, so the build stays green before
// anyone has placed the jars and before providers.arqit has any code
// that needs them.
val arqitSdkJars = fileTree("arqit_sdk") { include("**/*.jar") }

dependencies {
    // AES-256-GCM, HMAC-SHA256, HKDF-Expand: javax.crypto / java.security
    // (JDK built-ins — no extra dependency for ai.stls.core.crypto).

    // BouncyCastle — the PQC provider (hybrid X25519 + ML-KEM-768, NIST
    // FIPS 203 final), see ai.stls.core.providers.pqc. Pinned to 1.87, not
    // the 1.78.1 originally declared here: 1.78.1 only ships the pre-final
    // draft "Kyber" (org.bouncycastle.pqc.crypto.crystals.kyber), not the
    // standardized ML-KEM (org.bouncycastle.crypto.params.MLKEM*) — a
    // different byte encoding, not just a rename. Confirmed by inspecting
    // both jars' class lists before picking this version.
    implementation("org.bouncycastle:bcprov-jdk18on:1.87")

    // Envelope / handshake JSON (mirrors pydantic on Python, JSON.stringify on Node).
    implementation(platform("com.fasterxml.jackson:jackson-bom:2.17.2"))
    implementation("com.fasterxml.jackson.core:jackson-databind")

    // Redis-backed session cache (ai.stls.core.session.RedisSessionCache)
    // and the auth package's RedisKeyCache — async, CompletableFuture-
    // friendly client; same role as Node's "redis" npm package (a hard
    // dependency there too, not an optional extra like Python's `[redis]`).
    implementation("io.lettuce:lettuce-core:7.9.0.RELEASE")

    // ai.stls.core.auth.PostgresLoader — JDBC driver, pulled in eagerly
    // (unlike Python's lazily-imported asyncpg or Node's dynamically-
    // imported `pg`: Java has no equivalent of "only if installed"
    // without reflection). Only touched if PostgresLoader is actually
    // instantiated and used.
    implementation("org.postgresql:postgresql:42.7.15")

    compileOnly(arqitSdkJars)
    testCompileOnly(arqitSdkJars)
    testRuntimeOnly(arqitSdkJars)

    testImplementation(platform("org.junit:junit-bom:5.11.0"))
    testImplementation("org.junit.jupiter:junit-jupiter")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

tasks.test {
    useJUnitPlatform()
}

publishing {
    publications {
        create<MavenPublication>("maven") {
            from(components["java"])
        }
    }
}
