package ai.stls.core.handshake;

/** Port of PQCHandshakeError in python/stls-core and node/stls-core (handshake-pqc.ts). */
public class PqcHandshakeError extends RuntimeException {

    private final int code;

    public PqcHandshakeError(String message) {
        this(message, -32603);
    }

    public PqcHandshakeError(String message, int code) {
        super(message);
        this.code = code;
    }

    public int code() {
        return code;
    }
}
