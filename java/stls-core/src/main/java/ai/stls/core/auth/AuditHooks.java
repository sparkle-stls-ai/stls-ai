package ai.stls.core.auth;

import java.lang.System.Logger.Level;
import java.util.concurrent.CompletableFuture;

/**
 * Factory for the standard {@link AuditHook}. Port of the TS
 * {@code defaultAuditHook()} free function (auth/manager.ts).
 */
public final class AuditHooks {

    private static final System.Logger LOGGER = System.getLogger(AuditHooks.class.getName());

    private AuditHooks() {
    }

    /** Logs via {@link System.Logger} — INFO for a successful validation, WARNING otherwise. */
    public static AuditHook defaultHook() {
        return entry -> {
            Level level = entry.result() == AuthResult.OK ? Level.INFO : Level.WARNING;
            LOGGER.log(level, "[AUDIT] result={0} client={1} endpoint={2} addr={3} req_id={4}",
                    entry.result(),
                    entry.clientId() != null ? entry.clientId() : "—",
                    entry.endpoint(),
                    entry.remoteAddr().isEmpty() ? "—" : entry.remoteAddr(),
                    entry.requestId().isEmpty() ? "—" : entry.requestId());
            return CompletableFuture.completedFuture(null);
        };
    }
}
