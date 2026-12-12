package ai.stls.core.antireplay;

import java.util.concurrent.CompletableFuture;

/**
 * Anti-replay window for post-handshake STLS traffic (issue #100):
 * rejects an encrypted envelope whose IV has already been seen, within
 * a bounded time window, for the same sessionId.
 *
 * Design note — why the IV, not a new sequence-number field: the
 * originally discussed design added a monotonically increasing
 * sequence number per session+direction, bound into the AAD. That
 * would need a NEW envelope field (a wire-format change) and, more
 * seriously, a counter some single authority increments atomically —
 * but a {@link ai.stls.core.crypto.StlsTransport} can be reconstituted
 * from shared derived keys on more than one server replica (issue
 * #20's whole point), and two replicas independently incrementing
 * their own local counter could both assign the same seq to two
 * distinct, legitimate messages, rejecting one as a false-positive
 * replay.
 *
 * Every {@code encrypt()} call already generates a fresh, 96-bit
 * random IV — required for AES-GCM's own security (reusing an IV under
 * the same key is already catastrophic regardless of replay concerns),
 * so it is already, in effect, a per-message nonce. Tracking "have I
 * seen this (sessionId, iv) pair before" needs no new field, no
 * counter, and no cross-replica coordination for GENERATING values —
 * only for checking them, which is exactly what {@link RedisAntiReplayWindow}
 * already does atomically in one round trip (SET NX EX).
 *
 * Deliberately NOT wired into {@link ai.stls.core.crypto.StlsTransport}'s
 * decrypt methods themselves: those stay protocol-agnostic. The check
 * is meaningful only to the specific callers that terminate a session
 * — they call {@link #checkAndMark} themselves, AFTER decrypt has
 * already confirmed the envelope is cryptographically authentic.
 *
 * Port of python/stls-core/src/stls_core/stls_core_anti_replay.py and
 * node/stls-core/src/anti-replay.ts.
 */
public interface AntiReplayWindow {

    /**
     * Atomically checks whether (sessionId, iv) has been seen before
     * within the configured window, and marks it as seen if not.
     *
     * Resolves to true if not seen before (now marked seen; caller
     * should proceed), false if already seen (replay detected; caller
     * should reject).
     */
    CompletableFuture<Boolean> checkAndMark(String sessionId, byte[] iv);
}
