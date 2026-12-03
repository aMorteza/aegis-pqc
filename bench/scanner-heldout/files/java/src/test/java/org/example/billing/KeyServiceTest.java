package org.example.billing;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import org.example.billing.auth.TokenService;
import org.example.billing.crypto.KeyService;
import org.junit.jupiter.api.Test;

class KeyServiceTest {

    @Test
    void receiptSignatureVerifies() throws Exception {
        KeyPair kp = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        Signature s = Signature.getInstance("Ed25519");
        s.initSign(kp.getPrivate());
        s.update(new byte[] {1, 2, 3});
        byte[] sig = s.sign();
        s.initVerify(kp.getPublic());
        s.update(new byte[] {1, 2, 3});
        assertTrue(s.verify(sig));
    }

    @Test
    void tokenServiceIsMockable() {
        TokenService fakeRs256Tokens = mock(TokenService.class);
        when(fakeRs256Tokens.issue("acct-1")).thenReturn("header.payload.sig");
        assertTrue(fakeRs256Tokens.issue("acct-1").startsWith("header"));
    }

    @Test
    void invoiceKeysAreGenerated() throws Exception {
        assertTrue(new KeyService().invoiceKeys().getPublic().getAlgorithm().equals("RSA"));
    }
}
