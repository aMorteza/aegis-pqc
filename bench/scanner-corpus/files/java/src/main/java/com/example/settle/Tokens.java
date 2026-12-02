package com.example.settle;

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import java.security.PrivateKey;
import java.security.PublicKey;

public final class Tokens {
    private Tokens() {}

    public static String issue(String sub, PrivateKey key) {
        return Jwts.builder().setSubject(sub).signWith(key, SignatureAlgorithm.RS256).compact();
    }

    public static Object parse(String token, PublicKey pub) {
        return Jwts.parserBuilder().setSigningKey(pub).build().parseClaimsJws(token).getBody();
    }
}
