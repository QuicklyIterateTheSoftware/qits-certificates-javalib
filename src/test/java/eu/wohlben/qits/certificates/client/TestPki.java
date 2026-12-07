package eu.wohlben.qits.certificates.client;

import java.io.StringWriter;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Set;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

/**
 * Generated CAs and leaves for the suites. {@link #PUBLIC_ROOT} stands for a root of the JDK's
 * trust store (Let's Encrypt), {@link #PLATFORM_CA} for the platform anchors, {@link #STRANGER}
 * for a CA nobody trusts.
 */
final class TestPki {

  static final String DOMAIN = "example.test";

  static final List<String> NAMES = List.of(DOMAIN, "*." + DOMAIN, "*.qits." + DOMAIN);

  static final Ca PUBLIC_ROOT = Ca.root("CN=Test Public Root");

  static final Ca PUBLIC_INTERMEDIATE = PUBLIC_ROOT.intermediate("CN=Test Public R10");

  static final Ca PLATFORM_CA = Ca.root("CN=qits platform CA");

  static final Ca STRANGER = Ca.root("CN=Stranger CA");

  private TestPki() {}

  /** A leaf with its chain and key, as A1 or the deployer hands them out. */
  record Issued(X509Certificate leaf, List<X509Certificate> chain, KeyPair keys) {

    String serial() {
      return leaf.getSerialNumber().toString(16);
    }

    String chainPem() {
      return Pem.chain(chain);
    }

    String keyPem() {
      return Pem.pkcs8(keys.getPrivate());
    }

    Instant notAfter() {
      return leaf.getNotAfter().toInstant();
    }

    /** A1's 200 body. */
    String answer(boolean temporary) {
      return new io.vertx.core.json.JsonObject()
          .put("kind", "public")
          .put("serial", serial())
          .put("names", Pem.dnsNames(leaf).stream().toList())
          .put("notBefore", leaf.getNotBefore().toInstant().toString())
          .put("notAfter", notAfter().toString())
          .put("issuer", leaf.getIssuerX500Principal().getName())
          .put("staging", false)
          .put("certificate", Pem.certificate(leaf))
          .put("chain", chainPem())
          .put("key", keyPem())
          .put("temporary", temporary)
          .encode();
    }

    CertificatesApi.Answer parsed(boolean temporary) throws Exception {
      return CertificatesApi.parse(answer(temporary));
    }
  }

  /** A CA: its certificate, its key, and the chain above it (itself excluded). */
  record Ca(X509Certificate certificate, KeyPair keys, List<X509Certificate> above) {

    static Ca root(String name) {
      KeyPair keys = ec();
      X509Certificate certificate = sign(name, name, keys, keys, BigInteger.ONE, true, Instant.now().minus(Duration.ofDays(365)), Instant.now().plus(Duration.ofDays(3650)), List.of());
      return new Ca(certificate, keys, List.of());
    }

    Ca intermediate(String name) {
      KeyPair own = ec();
      X509Certificate certificate =
          sign(name, certificate().getSubjectX500Principal().getName(), own, keys, BigInteger.TWO, true, Instant.now().minus(Duration.ofDays(365)), Instant.now().plus(Duration.ofDays(1800)), List.of());
      List<X509Certificate> chain = new ArrayList<>();
      chain.add(certificate());
      chain.addAll(above);
      return new Ca(certificate, own, chain);
    }

    Set<TrustAnchor> anchors() {
      return Set.of(new TrustAnchor(certificate, null));
    }

    /** A leaf valid from {@code from} until {@code until}, for {@code names}. */
    Issued leaf(long serial, Instant from, Instant until, List<String> names) {
      KeyPair own = ec();
      X509Certificate leaf =
          sign("CN=" + (names.isEmpty() ? "no-names" : names.getFirst()), certificate.getSubjectX500Principal().getName(), own, keys, BigInteger.valueOf(serial), false, from, until, names);
      List<X509Certificate> chain = new ArrayList<>();
      chain.add(leaf);
      // An intermediate travels with the leaf; a root does not.
      if (!above.isEmpty()) {
        chain.add(certificate);
      }
      return new Issued(leaf, chain, own);
    }

    Issued leaf(long serial, Duration life, List<String> names) {
      Instant now = Instant.now();
      return leaf(serial, now.minus(Duration.ofHours(1)), now.plus(life), names);
    }

    Issued leaf(long serial, Duration life) {
      return leaf(serial, life, NAMES);
    }
  }

  /** A self-signed leaf, as the bootstrap's stand-in. */
  static Issued selfSigned(long serial) {
    KeyPair own = ec();
    X509Certificate leaf =
        sign("CN=" + DOMAIN, "CN=" + DOMAIN, own, own, BigInteger.valueOf(serial), false, Instant.now().minus(Duration.ofHours(1)), Instant.now().plus(Duration.ofDays(30)), NAMES);
    return new Issued(leaf, List.of(leaf), own);
  }

  static KeyPair ec() {
    try {
      KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
      generator.initialize(new ECGenParameterSpec("secp256r1"));
      return generator.generateKeyPair();
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }

  static KeyPair rsa() {
    try {
      KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
      generator.initialize(2048);
      return generator.generateKeyPair();
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }

  static X509Certificate sign(
      String subject,
      String issuer,
      KeyPair subjectKeys,
      KeyPair issuerKeys,
      BigInteger serial,
      boolean ca,
      Instant from,
      Instant until,
      List<String> names) {
    try {
      JcaX509v3CertificateBuilder builder =
          new JcaX509v3CertificateBuilder(
              new X500Name(issuer), serial, Date.from(from), Date.from(until), new X500Name(subject), subjectKeys.getPublic());
      if (ca) {
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
        builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));
      } else {
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
        GeneralName[] alternatives =
            names.stream().map(name -> new GeneralName(GeneralName.dNSName, name)).toArray(GeneralName[]::new);
        builder.addExtension(Extension.subjectAlternativeName, false, new GeneralNames(alternatives));
      }
      String algorithm = issuerKeys.getPrivate().getAlgorithm().equals("RSA") ? "SHA256withRSA" : "SHA256withECDSA";
      return new JcaX509CertificateConverter()
          .getCertificate(builder.build(new JcaContentSignerBuilder(algorithm).build(issuerKeys.getPrivate())));
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }

  static String pem(Object object) {
    try {
      StringWriter out = new StringWriter();
      try (JcaPEMWriter writer = new JcaPEMWriter(out)) {
        writer.writeObject(object);
      }
      return out.toString();
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }

  /** The access a suite judges with: the test roots, the test platform CA, a fixed bearer. */
  static CertificatesAccess access() {
    return new FixedAccess();
  }

  static final class FixedAccess implements CertificatesAccess {

    volatile Set<TrustAnchor> anchors = PLATFORM_CA.anchors();

    final List<Boolean> bearers = new java.util.concurrent.CopyOnWriteArrayList<>();

    @Override
    public eu.wohlben.qits.trust.BearerSource.Lookup bearer(boolean fresh) {
      bearers.add(fresh);
      return eu.wohlben.qits.trust.BearerSource.Lookup.of(fresh ? "fresh-token" : "held-token");
    }

    @Override
    public javax.net.ssl.X509TrustManager apiTrust() {
      try {
        java.security.KeyStore store = java.security.KeyStore.getInstance("PKCS12");
        store.load(null, null);
        store.setCertificateEntry("platform", PLATFORM_CA.certificate());
        javax.net.ssl.TrustManagerFactory factory =
            javax.net.ssl.TrustManagerFactory.getInstance(javax.net.ssl.TrustManagerFactory.getDefaultAlgorithm());
        factory.init(store);
        return (javax.net.ssl.X509TrustManager) factory.getTrustManagers()[0];
      } catch (Exception e) {
        throw new IllegalStateException(e);
      }
    }

    @Override
    public Set<TrustAnchor> publicRoots() {
      return PUBLIC_ROOT.anchors();
    }

    @Override
    public Set<TrustAnchor> platformAnchors() {
      return anchors;
    }
  }
}
