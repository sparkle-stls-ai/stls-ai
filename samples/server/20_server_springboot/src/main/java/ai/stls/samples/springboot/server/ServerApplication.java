package ai.stls.samples.springboot.server;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * 20_server_springboot — server half of the Spring Boot STLS sample.
 * See README.md for the full rationale; mirrors
 * samples/server/13_server_core's route shape, but as a real Spring Boot
 * webservice ({@code @RestController}, no hand-rolled HTTP) using
 * java/stls-core directly (no sidecar, no stls-a2a/stls-mcp).
 */
@SpringBootApplication
public class ServerApplication {

    public static void main(String[] args) {
        SpringApplication.run(ServerApplication.class, args);
    }
}
