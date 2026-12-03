package org.example.billing.crypto;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import javax.crypto.KeyAgreement;

/** Key and signature primitives for invoice signing and partner key exchange. */
public final class KeyService {

    private static final String ARCHIVE_SIG_ALG = "DSA";
    private static final String INVOICE_SIG = "SHA256withRSA";

    public KeyPair invoiceKeys() throws GeneralSecurityException {
        KeyPairGenerator rsaGen = KeyPairGenerator.getInstance("RSA");
        rsaGen.initialize(3072);
        return rsaGen.generateKeyPair();
    }

    public KeyPair terminalKeys() throws GeneralSecurityException {
        KeyPairGenerator ecGen = KeyPairGenerator.getInstance("EC");
        ecGen.initialize(new ECGenParameterSpec("secp256r1"));
        return ecGen.generateKeyPair();
    }

    public KeyPair receiptKeys() throws GeneralSecurityException {
        return KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
    }

    public KeyPair archiveKeys() throws GeneralSecurityException {
        KeyPairGenerator archiveGen = KeyPairGenerator.getInstance(ARCHIVE_SIG_ALG);
        archiveGen.initialize(2048);
        return archiveGen.generateKeyPair();
    }

    public byte[] signInvoice(PrivateKey key, byte[] invoice) throws GeneralSecurityException {
        Signature invoiceSig = Signature.getInstance(INVOICE_SIG);
        invoiceSig.initSign(key);
        invoiceSig.update(invoice);
        return invoiceSig.sign();
    }

    public boolean verifyTerminal(PublicKey key, byte[] msg, byte[] sig) throws GeneralSecurityException {
        Signature terminalSig = Signature.getInstance("SHA384withECDSA");
        terminalSig.initVerify(key);
        terminalSig.update(msg);
        return terminalSig.verify(sig);
    }

    public byte[] partnerSecret(PrivateKey ours, PublicKey theirs) throws GeneralSecurityException {
        KeyAgreement xdh = KeyAgreement.getInstance("X25519");
        xdh.init(ours);
        xdh.doPhase(theirs, true);
        return xdh.generateSecret();
    }

    public byte[] mainframeSecret(PrivateKey ours, PublicKey theirs) throws GeneralSecurityException {
        KeyAgreement ffdh = KeyAgreement.getInstance("DH");
        ffdh.init(ours);
        ffdh.doPhase(theirs, true);
        return ffdh.generateSecret();
    }
}
