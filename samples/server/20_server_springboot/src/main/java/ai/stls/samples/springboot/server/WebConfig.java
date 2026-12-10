package ai.stls.samples.springboot.server;

import org.springframework.context.annotation.Configuration;
import org.springframework.http.converter.HttpMessageConverter;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

import java.util.List;

/**
 * The real Arqit SDK jars (KEY_PROVIDER_NAME=arqit) bundle their own,
 * older kotlinx-serialization runtime (Kotlin-based SDK). Spring MVC
 * auto-detects {@code kotlinx.serialization.KSerializer} on the
 * classpath and registers a Kotlin-serialization
 * {@code HttpMessageConverter} as a response-writing candidate — but
 * that bundled runtime predates the API Spring 6.2 was compiled
 * against, so it fails at request time with a
 * {@code NoSuchMethodError} on {@code SerializersKt.serializerOrNull}.
 *
 * We only ever use Jackson (see every {@code @RequestBody}/{@code
 * ResponseEntity} in {@link StlsController}) and never touch Kotlin
 * serialization ourselves, so the safe fix is to drop that one
 * converter rather than strip kotlinx.serialization from the Arqit
 * jars outright — the Arqit SDK's own Kotlin code may still need its
 * bundled copy for its own (unrelated) internal use.
 */
@Configuration
public class WebConfig implements WebMvcConfigurer {

    @Override
    public void extendMessageConverters(List<HttpMessageConverter<?>> converters) {
        converters.removeIf(c -> c.getClass().getName().contains("KotlinSerialization"));
    }
}
