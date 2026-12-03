package org.example.billing.auth;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.RSAPublicKey;

/** Settlement partners send RS256 tokens; we answer with ES256. */
public final class PartnerJwt {

    public boolean accept(String token, RSAPublicKey partnerKey) throws Exception {
        SignedJWT jwt = SignedJWT.parse(token);
        return jwt.verify(new RSASSAVerifier(partnerKey));
    }

    public String reply(ECPrivateKey ours, String partnerId) throws Exception {
        JWTClaimsSet claims = new JWTClaimsSet.Builder().subject(partnerId).build();
        SignedJWT jwt = new SignedJWT(new JWSHeader(JWSAlgorithm.ES256), claims);
        jwt.sign(new ECDSASigner(ours));
        return jwt.serialize();
    }
}
