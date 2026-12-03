package org.example.billing.auth;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.time.Instant;
import java.util.Date;

public final class TokenService {

    private final PrivateKey signingKey;
    private final PublicKey verifyKey;

    public TokenService(PrivateKey signingKey, PublicKey verifyKey) {
        this.signingKey = signingKey;
        this.verifyKey = verifyKey;
    }

    public String issue(String account) {
        return Jwts.builder()
                .subject(account)
                .expiration(Date.from(Instant.now().plusSeconds(900)))
                .signWith(signingKey, Jwts.SIG.RS256)
                .compact();
    }

    public Claims verify(String token) {
        return Jwts.parser().verifyWith(verifyKey).build().parseSignedClaims(token).getPayload();
    }
}
