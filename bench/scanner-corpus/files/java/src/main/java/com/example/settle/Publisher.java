package com.example.settle;

import java.security.KeyPair;

public final class Publisher {
    private Publisher() {}

    public static byte[] publish(byte[] data) throws Exception {
        KeyPair kp = Keys.rsa();
        return Keys.rsaSign(kp, data);
    }
}
