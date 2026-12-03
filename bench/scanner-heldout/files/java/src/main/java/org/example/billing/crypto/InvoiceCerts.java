package org.example.billing.crypto;

import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.Security;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Date;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

public final class InvoiceCerts {

    static {
        Security.addProvider(new BouncyCastleProvider());
    }

    public X509Certificate selfSigned(KeyPair kp, String cn) throws Exception {
        X500Name name = new X500Name("CN=" + cn);
        Date from = new Date();
        Date to = new Date(from.getTime() + 365L * 86_400_000L);
        var builder = new JcaX509v3CertificateBuilder(name, BigInteger.ONE, from, to, name, kp.getPublic());
        var signer = new JcaContentSignerBuilder("SHA256withRSA").build(kp.getPrivate());
        return new JcaX509CertificateConverter().getCertificate(builder.build(signer));
    }

    public X509Certificate parse(byte[] der) throws Exception {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        return (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(der));
    }
}
