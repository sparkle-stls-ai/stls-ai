package ai.stls.core.handshake;

/** Port of HandshakeError in python/stls-core and node/stls-core (handshake.ts). */
public class HandshakeError extends RuntimeException {

    /** JSON-RPC-style error code, default -32603 (internal error), same default as Python/Node. */
    private final int code;

    public HandshakeError(String message) {
        this(message, -32603);
    }

    public HandshakeError(String message, int code) {
        super(message);
        this.code = code;
    }

    public int code() {
        return code;
    }
}
