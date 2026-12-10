package ai.stls.core.atrest;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Java mirror of python/stls-core's and node/stls-core's AtRestCipher
 * coverage: seal/open round trip, domain separation by label, tamper
 * detection, and KEK validation.
 */
class AtRestCipherTest {

    private static final SecureRandom RANDOM = new SecureRandom();

    private static byte[] randomKek() {
        byte[] kek = new byte[32];
        RANDOM.nextBytes(kek);
        return kek;
    }

    @Test
    void sealOpenRoundTrips() {
        AtRestCipher cipher = new AtRestCipher(randomKek(), "test-label");
        byte[] plaintext = "payload di test at-rest".getBytes(StandardCharsets.UTF_8);
        assertArrayEquals(plaintext, cipher.open(cipher.seal(plaintext)));
    }

    @Test
    void sealIsNonDeterministic() {
        AtRestCipher cipher = new AtRestCipher(randomKek(), "test-label");
        byte[] plaintext = "same plaintext".getBytes(StandardCharsets.UTF_8);
        byte[] sealed1 = cipher.seal(plaintext);
        byte[] sealed2 = cipher.seal(plaintext);
        assertFalse(Arrays.equals(sealed1, sealed2), "two seal() calls with the same plaintext must differ (random nonce)");
    }

    @Test
    void differentLabelsAreNotInterchangeable() {
        byte[] kek = randomKek();
        AtRestCipher a = new AtRestCipher(kek, "label-a");
        AtRestCipher b = new AtRestCipher(kek, "label-b");
        byte[] sealed = a.seal("secret".getBytes(StandardCharsets.UTF_8));
        assertThrows(IllegalStateException.class, () -> b.open(sealed));
    }

    @Test
    void tamperedBlobFailsToOpen() {
        AtRestCipher cipher = new AtRestCipher(randomKek(), "test-label");
        byte[] sealed = cipher.seal("secret".getBytes(StandardCharsets.UTF_8));
        sealed[sealed.length - 1] ^= 0x01; // flip a bit in the GCM tag
        assertThrows(IllegalStateException.class, () -> cipher.open(sealed));
    }

    @Test
    void tooShortBlobRaisesIllegalArgumentException() {
        AtRestCipher cipher = new AtRestCipher(randomKek(), "test-label");
        assertThrows(IllegalArgumentException.class, () -> cipher.open(new byte[10]));
    }

    @Test
    void wrongKekLengthRaisesIllegalArgumentException() {
        assertThrows(IllegalArgumentException.class, () -> new AtRestCipher(new byte[16], "test-label"));
    }

    @Test
    void fromEnvReturnsNullWhenUnset() {
        assertNull(AtRestCipher.fromEnv("test-label", "STLS_CORE_ATREST_KEY_DEFINITELY_UNSET_VAR"));
    }
}
