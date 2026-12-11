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
                        // These jars bundle the FULL slf4j-api and
                        // log4j-core/api libraries (not just a binder) —
                        // confirmed via `unzip -l`, ~1500 entries each —
                        // so the whole trees must go, not just */impl/*,
                        // or Spring Boot's own slf4j-api/Logback loses
                        // class-identity races against these duplicates.
                        val isLoggingBinder = name.startsWith("org/slf4j/") ||
                                name.startsWith("org/apache/logging/") ||
                                name.startsWith("META-INF/versions/9/org/apache/logging/") ||
                                name.startsWith("META-INF/services/org.slf4j.") ||
                                name.startsWith("META-INF/services/org.apache.logging.")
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
