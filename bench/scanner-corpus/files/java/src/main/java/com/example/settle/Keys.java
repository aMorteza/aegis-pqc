package com.example.settle;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import javax.crypto.KeyAgreement;

/** Key material for the settlement service. Previously RSA-only (see ADR-0042). */
public final class Keys {
    private Keys() {}

    public static KeyPair rsa() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(3072);
        if (g.getProvider() == null) throw new IllegalStateException("RSA provider missing");
        return g.generateKeyPair();
    }

    public static byte[] rsaSign(KeyPair kp, byte[] data) throws Exception {
        Signature s = Signature.getInstance("SHA256withRSA");
        s.initSign(kp.getPrivate());
        s.update(data);
        return s.sign();
    }

    public static byte[] legacySign(KeyPair kp, byte[] data) throws Exception {
        Signature s = Signature.getInstance("SHA1withRSA");
        s.initSign(kp.getPrivate());
        s.update(data);
        return s.sign();
    }

    public static KeyPair rsaQualified() throws Exception {
        return java.security.KeyPairGenerator.getInstance("RSA").generateKeyPair();
    }

    public static KeyPair ec() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        return g.generateKeyPair();
    }

    public static byte[] ecSign(KeyPair kp, byte[] data) throws Exception {
        Signature s = Signature.getInstance("SHA256withECDSA");
        s.initSign(kp.getPrivate());
        s.update(data);
        return s.sign();
    }

    public static KeyPair ed25519() throws Exception {
        return KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
    }

    public static KeyPair x25519() throws Exception {
        return KeyPairGenerator.getInstance("X25519").generateKeyPair();
    }

    public static KeyAgreement xdh() throws Exception {
        return KeyAgreement.getInstance("XDH");
    }

    public static KeyPair dsa() throws Exception {
        return KeyPairGenerator.getInstance("DSA").generateKeyPair();
    }

    public static KeyAgreement dh() throws Exception {
        return KeyAgreement.getInstance("DH");
    }
}
