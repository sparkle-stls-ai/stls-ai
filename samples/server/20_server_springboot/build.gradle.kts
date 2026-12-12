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

// No Arqit SDK jars on this build script at all — unlike the earlier
// stripArqitSdkJars approach this file used to carry (see git history
// and issue #110), KEY_PROVIDER_NAME=arqit no longer needs this
// sample's own runtime classpath to carry the proprietary SDK jars
// (stripped or otherwise). java/stls-core's KeyProviderFactory loads
// them itself, isolated, only if-and-when "arqit" is actually
// requested — see ArqitIsolatedClassLoader's Javadoc and README.md
// "Arqit SDK setup" for how to point ARQIT_SDK_JARS_DIR at them. A
// pre-existing Spring Boot service adding stls-ai for base/pqc only
// (the common case this sample is meant to model) touches nothing
// here beyond the one `implementation("ai.stls:stls-core")` line.
dependencies {
    implementation("org.springframework.boot:spring-boot-starter-web")
    implementation("ai.stls:stls-core")

    testImplementation("org.springframework.boot:spring-boot-starter-test")
}

tasks.test {
    useJUnitPlatform()
}
