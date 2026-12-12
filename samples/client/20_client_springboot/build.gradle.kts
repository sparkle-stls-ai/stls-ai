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

// Same Arqit SDK jars java/stls-core itself builds against — see
// samples/server/20_server_springboot/build.gradle.kts for the full
// rationale (not gated on KEY_PROVIDER_NAME=arqit at build-script
// level, and re-zipped rather than added raw, both for the same
// reasons documented there).
val arqitSdkRawDir = file("../../../java/stls-core/arqit_sdk")
val arqitSdkRuntimeDir = layout.buildDirectory.dir("arqit-sdk-runtime").get().asFile

val stripArqitSdkJars by tasks.registering {
    val inputJars = fileTree(arqitSdkRawDir) {
        include("**/*.jar")
        exclude("**/arqit-quantumcloud-registration/**")
        // Archived previous-SDK-version jars (arqit_sdk/26.01/) — see
        // the server sample's build.gradle.kts for why.
        exclude("**/26.01/**")
        // FIPS BouncyCastle (arqit_sdk/_fips-deps/) — see the server
        // sample's build.gradle.kts for the full rationale (791 exact
        // class-name collisions with the pinned bcprov-jdk18on:1.87,
        // confirmed by direct byte comparison; KEY_PROVIDER_NAME=arqit
        // against the real cloud is a known, tracked gap in this
        // sample as a result, not silently papered over).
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
                        // See samples/server/20_server_springboot/build.gradle.kts
                        // for the full rationale — surgical strip, not a
                        // blanket "org/apache/logging/**" (that wrongly
                        // also removed log4j-api-kotlin's own
                        // org/apache/logging/log4j/kotlin/** API classes,
                        // which the SDK's BCSSLContextProvider calls
                        // directly, breaking `arqit` even before the FIPS
                        // gap in issue #110). Only the real SLF4J
                        // binder/bridge (org/apache/logging/slf4j/**,
                        // org/slf4j/impl/**) and the log4j-core engine
                        // (org/apache/logging/log4j/core/**) are stripped;
                        // log4j-api and log4j-api-kotlin survive.
                        val isLoggingBinder = name.startsWith("org/slf4j/impl/") ||
                                name.startsWith("org/apache/logging/slf4j/") ||
                                name.startsWith("org/apache/logging/log4j/core/") ||
                                name.startsWith("META-INF/versions/9/org/apache/logging/slf4j/") ||
                                name.startsWith("META-INF/versions/9/org/apache/logging/log4j/core/") ||
                                name.startsWith("META-INF/services/org.slf4j.") ||
                                name == "META-INF/services/org.apache.logging.log4j.spi.Provider"
                        // Also bundle a full, older org/bouncycastle/** —
                        // stripped so the single pinned bcprov-jdk18on:1.87
                        // (java/stls-core's own dependency) is the only
                        // BouncyCastle on the classpath; see the server
                        // sample's build.gradle.kts for the full story
                        // (NoSuchMethodError in PqcCrypto's X25519 otherwise).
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
    implementation("org.springframework.boot:spring-boot-starter")
    // Jackson only (ObjectMapper/annotations) — not spring-boot-starter-web,
    // since this is a one-shot CLI app with no embedded server
    // (WebApplicationType.NONE in ClientApplication.main).
    implementation("org.springframework.boot:spring-boot-starter-json")
    implementation("ai.stls:stls-core")
    runtimeOnly(fileTree(arqitSdkRuntimeDir) { include("**/*.jar") })

    testImplementation("org.springframework.boot:spring-boot-starter-test")
}

tasks.matching { it.name in setOf("bootRun", "bootJar", "jar", "test") }.configureEach {
    dependsOn(stripArqitSdkJars)
}

tasks.test {
    useJUnitPlatform()
}

// See samples/server/20_server_springboot/build.gradle.kts: the Arqit
// SDK's own resolved dependency tree (arqit_sdk/_shared-deps/)
// includes the same jackson-annotations version Spring Boot's own
// dependency management resolves here — safe to dedupe (identical
// bytes, not a version conflict).
tasks.withType<Jar> {
    duplicatesStrategy = DuplicatesStrategy.EXCLUDE
}
