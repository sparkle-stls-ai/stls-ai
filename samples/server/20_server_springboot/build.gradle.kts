import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream

plugins {
    java
    id("org.springframework.boot") version "3.5.16"
    id("io.spring.dependency-management") version "1.1.7"
}

group = "ai.stls.samples"
version = "0.0.0"

java {
    toolchain {
        languageVersion.set(JavaLanguageVersion.of(17))
    }
}

repositories {
    mavenCentral()
}

// Same Arqit SDK jars java/stls-core itself builds against — see its
// build.gradle.kts for the full rationale. java/stls-core only declares
// them compileOnly (never bundled into its own runtime classpath, let
// alone exposed to a consumer transitively), so KEY_PROVIDER_NAME=arqit
// needs this sample to add them to ITS OWN runtime classpath directly,
// exactly like ArqitRealCloudEndToEndTest does.
//
// Not gated on KEY_PROVIDER_NAME=arqit at build-script level: a Gradle
// daemon's System.getenv() is frozen at daemon-start time, not
// refreshed per build invocation, so such a check here would silently
// never re-trigger across base→pqc→arqit runs reusing the same warm
// daemon (confirmed the hard way). Harmless when arqit_sdk/ has no
// jars (fileTree over a missing directory yields an empty collection):
// a no-op, base/pqc still work.
//
// Re-zipped (not added raw) into this sample's own build/ directory:
// the real Arqit "-all.jar"s are code-signed, shaded uber jars that
// each bundle their OWN copy of org/slf4j/impl/** and
// org/apache/logging/slf4j/** — fine standalone (see
// ArqitRealCloudEndToEndTest, run alone with no competing logging
// framework on the classpath), but fatal alongside Spring Boot's own
// Logback/log4j-to-slf4j: the JVM's classloader refuses to define a
// class in a package that already has classes from a differently-signed
// jar (java.lang.SecurityException: "signer information does not
// match" — confirmed when the raw jars were added straight to this
// app's runtime classpath). Stripping each jar's signature files
// (META-INF/*.SF|*.RSA|*.DSA) removes the signing claim that triggers
// that check; stripping the bundled slf4j/log4j binder classes leaves
// Spring Boot's own Logback binding as the only one on the classpath.
// These jars also bundle a full, older copy of org/bouncycastle/** —
// stripped for the same reason: java/stls-core pins
// bcprov-jdk18on:1.87 (see its own build.gradle.kts), and these jars
// are added to runtimeOnly unconditionally for every KEY_PROVIDER_NAME
// (see the note above on why this isn't gated), so without this,
// PqcCrypto's X25519 keypair generation picks up a method signature
// from the OLDER bundled copy instead of the pinned one — split
// package, java.lang.NoSuchMethodError — even on a pqc-only run that
// never touches Arqit. Confirmed the real Arqit SDK code itself still
// works against the single pinned 1.87 after this (re-verified against
// the real cloud, not just by inspection).
//
// Every other class — the actual proprietary Arqit SDK code this
// exists to run — is copied through byte-for-byte, unmodified.
//
// Future improvement: an isolated classloader scoped to the Arqit
// provider would avoid touching jar bytes at all — see README.md's
// "Possible future improvement" note for why that's not done here.
val arqitSdkRawDir = file("../../../java/stls-core/arqit_sdk")
val arqitSdkRuntimeDir = layout.buildDirectory.dir("arqit-sdk-runtime").get().asFile

val stripArqitSdkJars by tasks.registering {
    val inputJars = fileTree(arqitSdkRawDir) {
        include("**/*.jar")
        exclude("**/arqit-quantumcloud-registration/**")
        // Archived previous-SDK-version jars (java/stls-core's own
        // rollback copy of the old fat jars, under arqit_sdk/26.01/)
        // — never ship two SDK generations' classes on the same
        // runtime classpath at once.
        exclude("**/26.01/**")
        // FIPS BouncyCastle (bc-fips/bcpqc-fips/bctls-fips/bcutil-fips,
        // added to java/stls-core/arqit_sdk/_fips-deps/ for the Arqit
        // SDK v26.06 runtime requirement — see java/stls-core's own
        // build.gradle.kts/README "Arqit SDK setup"). Deliberately
        // excluded here, not just left unstripped: these jars are
        // almost entirely org/bouncycastle/** themselves (that's their
        // whole content), so running them through this same
        // strip-bouncycastle pass below would gut them to near-nothing
        // — defeating the one thing they're for. Adding them RAW
        // instead isn't safe either: confirmed via direct byte
        // comparison that bc-fips-2.1.2.jar shares 791 exact
        // fully-qualified class names with the pinned
        // bcprov-jdk18on:1.87 dependency (including
        // org.bouncycastle.math.ec.rfc7748.X25519 — the exact class
        // that broke PqcCrypto before, from the OLD bundled
        // BouncyCastle this same stripping pass already defends
        // against). Since this sample's runtime classpath is shared
        // across all three KEY_PROVIDER_NAME choices by design (see
        // the note above on why that isn't gated), putting the real
        // FIPS jars on it risks shadowing bcprov-jdk18on's own classes
        // for `pqc`/`base` runs that never even touch Arqit. Net
        // effect: KEY_PROVIDER_NAME=arqit against the real cloud does
        // not currently work in this sample (the SDK's internal HTTPS
        // client needs a live BouncyCastleFipsProvider at runtime) —
        // tracked as a known gap, not silently papered over; see
        // README.md's "Possible future improvement" (an isolated
        // classloader) for the real fix.
        exclude("**/_fips-deps/**")
    }
    inputs.files(inputJars)
    outputs.dir(arqitSdkRuntimeDir)

    doLast {
        arqitSdkRuntimeDir.mkdirs()
        inputJars.forEach { jarFile ->
            val outFile = arqitSdkRuntimeDir.resolve(jarFile.name)
            ZipFile(jarFile).use { zip ->
                ZipOutputStream(outFile.outputStream()).use { out ->
                    zip.entries().asSequence().forEach { entry ->
                        val name = entry.name
                        val isSignatureFile = name.startsWith("META-INF/") &&
                                (name.endsWith(".SF") || name.endsWith(".RSA") || name.endsWith(".DSA"))
                        // Surgical, not a blanket "org/apache/logging/**"
                        // strip (that broke `arqit` again on 2026-12-12:
                        // it also removed org/apache/logging/log4j/kotlin/**
                        // from arqit_sdk/_shared-deps/log4j-api-kotlin-*.jar
                        // — an API the SDK's own BCSSLContextProvider calls
                        // directly for its logging, not a competing binder,
                        // so stripping it threw NoClassDefFoundError before
                        // the FIPS BouncyCastleFipsProvider check in issue
                        // #110 was ever reached). Only the two actual SLF4J
                        // binder/bridge jars (log4j-slf4j-impl,
                        // log4j-slf4j2-impl — both package their classes
                        // under org/apache/logging/slf4j/**, the SLF4J 1.x
                        // compat classes under org/slf4j/impl/**, and
                        // register via META-INF/services/org.slf4j.*) and
                        // the real log4j-core engine (org/apache/logging/
                        // log4j/core/**, which registers itself via
                        // META-INF/services/org.apache.logging.log4j.spi.Provider)
                        // are stripped. log4j-api itself and log4j-api-kotlin
                        // (both under org/apache/logging/log4j/** but NOT
                        // .../core/** or .../slf4j/**) survive intact —
                        // Log4j2's own LogManager falls back to its built-in
                        // SimpleLogger when no Provider service is found, so
                        // losing log4j-core's engine (but not its API) never
                        // throws.
                        val isLoggingBinder = name.startsWith("org/slf4j/impl/") ||
                                name.startsWith("org/apache/logging/slf4j/") ||
                                name.startsWith("org/apache/logging/log4j/core/") ||
                                name.startsWith("META-INF/versions/9/org/apache/logging/slf4j/") ||
                                name.startsWith("META-INF/versions/9/org/apache/logging/log4j/core/") ||
                                name.startsWith("META-INF/services/org.slf4j.") ||
                                name == "META-INF/services/org.apache.logging.log4j.spi.Provider"
                        val isBouncyCastle = name.startsWith("org/bouncycastle/") ||
                                name.startsWith("META-INF/services/org.bouncycastle.")
                        if (!isSignatureFile && !isLoggingBinder && !isBouncyCastle) {
                            out.putNextEntry(ZipEntry(name))
                            if (!entry.isDirectory) {
                                zip.getInputStream(entry).copyTo(out)
                            }
                            out.closeEntry()
                        }
                    }
                }
            }
        }
    }
}

dependencies {
    implementation("org.springframework.boot:spring-boot-starter-web")
    implementation("ai.stls:stls-core")
    runtimeOnly(fileTree(arqitSdkRuntimeDir) { include("**/*.jar") })

    testImplementation("org.springframework.boot:spring-boot-starter-test")
}

// A FileCollection's .builtBy() doesn't make bootRun/bootJar actually
// run stripArqitSdkJars first in practice here (confirmed: it never
// ran before these were added as explicit task dependencies) — those
// tasks resolve the runtime classpath lazily at execution time, not
// through a path that reliably picks up a FileCollection's own task
// dependencies. Force the ordering explicitly instead.
tasks.matching { it.name in setOf("bootRun", "bootJar", "jar", "test") }.configureEach {
    dependsOn(stripArqitSdkJars)
}

tasks.test {
    useJUnitPlatform()
}

// New in the Arqit SDK v26.06 sync: the SDK's own resolved dependency
// tree (now vendored in arqit_sdk/_shared-deps/, since the SDK stopped
// shipping shaded fat jars) includes jackson-annotations-2.21.jar —
// the exact same version Spring Boot's own dependency management also
// resolves here, confirmed by comparing both jars' bytes/version
// strings. bootJar fails on the resulting duplicate zip entry unless
// told how to resolve it; EXCLUDE (keep whichever copy is seen first)
// is safe specifically because the two copies are identical, not a
// version conflict being silently papered over.
tasks.withType<Jar> {
    duplicatesStrategy = DuplicatesStrategy.EXCLUDE
}
