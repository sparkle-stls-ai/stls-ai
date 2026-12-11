plugins {
    `java-library`
    `maven-publish`
}

group = "ai.stls"
version = "0.1.14"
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
val arqitSdkJars = fileTree("arqit_sdk") {
    include("**/*.jar")
    // The registration module's fat jar bundles its own (older)
    // org.junit.jupiter.api.Assertions, which shadows the real
    // junit-jupiter-api on the test compile classpath and breaks every
    // test using assertInstanceOf (added in JUnit 5.8) — not just this
    // package's own tests. Safe to exclude outright: device
    // registration is out of scope for this port (assumed already
    // done out-of-band, same as python/stls-core's arqit_py provider —
    // see ai.stls.core.providers.arqit's package-info.java), so nothing
    // here ever references uk.arqit.device.registration.*.
    exclude("**/arqit-quantumcloud-registration/**")
    // Archived old-version jars kept for rollback (see
    // "Arqit SDK setup" in README.md) — never on the classpath.
    exclude("26.01/**")
    // FIPS BouncyCastle (bc-fips/bcpqc-fips/bctls-fips/bcutil-fips) —
    // excluded from this fileTree entirely, kept in its own directory
    // and wired separately below. Never on compileOnly/testCompileOnly:
    // nothing in this port's own source references org.bouncycastle.*
    // directly (only uk.arqit.device.*), so compilation never needed
    // it — confirmed by a clean compileJava with it absent.
    exclude("_fips-deps/**")
}
val arqitSdkPresent = !arqitSdkJars.isEmpty

// Since Arqit SDK 26.06, the SDK's own internal HTTPS client
// (BCSSLContextProvider, used by every real HTTP call — device auth,
// provisioning, policy) requires the real org.bouncycastle.jcajce.
// provider.BouncyCastleFipsProvider class at RUNTIME — confirmed by
// direct reproduction: ArqitRealCloudEndToEndTest fails with
// NoClassDefFoundError without it. This did not exist in the SDK
// version arqitSdkJars was previously verified against; it is not
// optional like the old SDK's own bundled BC was. Kept in its own
// fileTree, never added to compileOnly/testCompileOnly/the default
// test runtime classpath — only to the one isolated real-cloud test's
// runtime below, same gate as arqitSdkJars itself. bc-fips/bcpqc-fips
// are FIPS-edition BouncyCastle (different artifact, same
// org.bouncycastle.jcajce.provider.* package names as the regular
// bcprov-jdk18on:1.87 this project pins for its own PQC provider) —
// the two are not meant to coexist on one classpath, which is exactly
// why ArqitRealCloudEndToEndTest must keep running alone
// (`./gradlew test --tests ArqitRealCloudEndToEndTest`), never
// alongside PqcCryptoTest/HandshakePqcTest/ClientHandshakeTest in the
// same JVM.
val arqitFipsJars = fileTree("arqit_sdk/_fips-deps") {
    include("**/*.jar")
}

// Files that import uk.arqit.device.* (the real SDK's packages)
// directly — everything else in ai.stls.core.providers.arqit (notably
// ArqitDeviceConfig, ArqitProviderSupport, and the whole key-store
// layer from the previous increment) has no such import and always
// compiles. Excluded from compileJava/compileTestJava below when the
// jars aren't present, so the rest of java/stls-core's single source
// set — which shares one javac invocation with this package — still
// builds for anyone without the proprietary SDK. See
// ai.stls.core.providers.KeyProviderFactory's Javadoc for how the rest
// of the module reaches KeyProviderArqit (also excluded here, since it
// directly references the two below) without a compile-time reference.
val arqitSdkDependentSources = listOf(
    "ai/stls/core/providers/arqit/ArqitKeyNotifier.java",
    "ai/stls/core/providers/arqit/KeyProviderClientArqit.java",
    "ai/stls/core/providers/arqit/KeyProviderServerArqit.java",
    "ai/stls/core/providers/arqit/KeyProviderArqit.java",
)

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
    // No testRuntimeOnly(arqitSdkJars): every Arqit SDK fat jar bundles
    // its own (older) full copy of BouncyCastle, which shadows the
    // pinned bcprov-jdk18on:1.87 above on the test runtime classpath
    // and silently breaks every PQC/handshake test that needs the
    // final-FIPS-203 ML-KEM classes (confirmed by direct reproduction:
    // adding it back made PqcCryptoTest/HandshakePqcTest/ClientHandshakeTest
    // fail with NoSuchMethodError/SecurityException). None of this
    // package's tests construct real uk.arqit.device.* objects at
    // runtime (no live device to test against — see package-info.java),
    // so nothing here actually needs the SDK on the test JVM's classpath.
    //
    // EXCEPTION: ArqitRealCloudEndToEndTest deliberately does construct
    // real uk.arqit.device.* objects — but only runs when
    // ARQIT_CLIENT_CONFIG/ARQIT_SERVER_CONFIG are explicitly set (see
    // its own Javadoc), which nobody sets in a normal dev/CI run. Gated
    // on those same two env vars so the default `./gradlew test` never
    // adds these jars to testRuntimeOnly, and therefore never risks the
    // shadowing regression above — only a deliberate, isolated
    // invocation of that one test does, and it should be run alone
    // (`./gradlew test --tests ArqitRealCloudEndToEndTest`), not
    // alongside the rest of the suite.
    if (System.getenv("ARQIT_CLIENT_CONFIG") != null && System.getenv("ARQIT_SERVER_CONFIG") != null) {
        testRuntimeOnly(arqitSdkJars)
        testRuntimeOnly(arqitFipsJars)
    }

    testImplementation(platform("org.junit:junit-bom:5.11.0"))
    testImplementation("org.junit.jupiter:junit-jupiter")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

tasks.test {
    useJUnitPlatform()
}

if (!arqitSdkPresent) {
    tasks.named<JavaCompile>("compileJava") {
        exclude(arqitSdkDependentSources)
    }
    tasks.named<JavaCompile>("compileTestJava") {
        exclude(
            "ai/stls/core/providers/arqit/ArqitRealCloudEndToEndTest.java",
        )
    }
}

publishing {
    publications {
        create<MavenPublication>("maven") {
            from(components["java"])
        }
    }
}
