package ai.stls.core.auth;

import java.util.concurrent.CompletableFuture;

/**
 * Port of the TS {@code AuditHook} type alias (auth/manager.ts).
 */
@FunctionalInterface
public interface AuditHook {

    CompletableFuture<Void> onAudit(AuditEntry entry);
}
