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

// See samples/server/20_server_springboot/build.gradle.kts: no Arqit
// SDK jars on this build script either — java/stls-core's
// KeyProviderFactory loads them itself, isolated, only when "arqit" is
// actually requested (ARQIT_SDK_JARS_DIR, see README.md).
dependencies {
    implementation("org.springframework.boot:spring-boot-starter")
    // Jackson only (ObjectMapper/annotations) — not spring-boot-starter-web,
    // since this is a one-shot CLI app with no embedded server
    // (WebApplicationType.NONE in ClientApplication.main).
    implementation("org.springframework.boot:spring-boot-starter-json")
    implementation("ai.stls:stls-core")

    testImplementation("org.springframework.boot:spring-boot-starter-test")
}

tasks.test {
    useJUnitPlatform()
}
