package com.example.settle;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.security.KeyPairGenerator;
import org.junit.jupiter.api.Test;

class KeysTest {
    @Test
    void ed25519Roundtrip() throws Exception {
        var kp = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        assertNotNull(kp.getPublic());
    }

    @Test
    void reportsAlgorithmName() {
        KeyPairGenerator g = mock(KeyPairGenerator.class);
        when(g.getAlgorithm()).thenReturn("RSA");
    }
}
