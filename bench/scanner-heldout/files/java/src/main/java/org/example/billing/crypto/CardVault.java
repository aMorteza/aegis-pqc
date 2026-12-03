package org.example.billing.crypto;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.HexFormat;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** PAN tokenisation. New rows use AES-GCM; old rows need the legacy path. */
public final class CardVault {

    private static final String CURRENT_TRANSFORM = "AES/GCM/NoPadding";

    public byte[] sealPan(byte[] key, byte[] iv, byte[] pan) throws GeneralSecurityException {
        Cipher c = Cipher.getInstance(CURRENT_TRANSFORM);
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv));
        return c.doFinal(pan);
    }

    public byte[] openLegacyPan(byte[] key, byte[] blob) throws GeneralSecurityException {
        Cipher legacy = Cipher.getInstance("AES");
        legacy.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"));
        return legacy.doFinal(blob);
    }

    public byte[] openPartnerFile(byte[] key, byte[] blob) throws GeneralSecurityException {
        Cipher partner = Cipher.getInstance("AES/ECB/PKCS5Padding");
        partner.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"));
        return partner.doFinal(blob);
    }

    public String panFingerprint(String pan) throws GeneralSecurityException {
        MessageDigest md = MessageDigest.getInstance("SHA-1");
        return HexFormat.of().formatHex(md.digest(pan.getBytes(StandardCharsets.US_ASCII)));
    }

    public String fileChecksum(byte[] data) throws GeneralSecurityException {
        return HexFormat.of().formatHex(MessageDigest.getInstance("MD5").digest(data));
    }

    public String panIndex(byte[] data) throws GeneralSecurityException {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data));
    }

    public byte[] acquirerMac(byte[] key, byte[] msg) throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA1");
        mac.init(new SecretKeySpec(key, "HmacSHA1"));
        return mac.doFinal(msg);
    }
}
