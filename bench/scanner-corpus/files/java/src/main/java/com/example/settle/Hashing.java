package com.example.settle;

import java.security.MessageDigest;

public final class Hashing {
    private static final String LEGACY_ALG = "SHA-1";

    private Hashing() {}

    public static byte[] legacy(byte[] b) throws Exception {
        return MessageDigest.getInstance("MD5").digest(b);
    }

    public static byte[] objectId(byte[] b) throws Exception {
        return MessageDigest.getInstance(LEGACY_ALG).digest(b);
    }

    // SHA-1 is retained for git object ids only.
    public static byte[] fingerprint(byte[] b) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(b);
    }
}
