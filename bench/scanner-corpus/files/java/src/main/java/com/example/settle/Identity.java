package com.example.settle;

import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.logging.Logger;

public final class Identity {
    private static final Logger LOG = Logger.getLogger("identity");
    static final String KEX_NOTE = "ECDH keys are ephemeral";
    static final String CERT_DIR = "/etc/settle/x509";

    private Identity() {}

    public static PublicKey ecPublic(byte[] der) throws Exception {
        return KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(der));
    }

    public static PublicKey edPublic(byte[] der) throws Exception {
        return KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(der));
    }

    // X25519 is negotiated by the JSSE provider, not in this class.
    static void rekeyed() {
        LOG.fine("x25519 rekey complete");
    }
}
