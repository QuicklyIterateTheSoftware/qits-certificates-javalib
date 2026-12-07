package eu.wohlben.qits.certificates.client;

import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

/**
 * A self-signed certificate made in memory, so the TLS listener can bind before any real
 * certificate is held. No client trusts it, and the readiness check is DOWN while it is served.
 */
final class Placeholder {

  private Placeholder() {}

  /** The name it carries when the service names none. */
  static final String NAME = "placeholder.invalid";

  static final String SUBJECT = "qits placeholder: no public certificate yet";

  private static final String ECDSA_WITH_SHA256 = "1.2.840.10045.4.3.2";
  private static final String COMMON_NAME = "2.5.4.3";
  private static final String SUBJECT_ALT_NAME = "2.5.29.17";
  private static final String EXTENDED_KEY_USAGE = "2.5.29.37";
  private static final String SERVER_AUTH = "1.3.6.1.5.5.7.3.1";

  /** An EC P-256 certificate for {@code served} (or {@value #NAME}), valid from a minute ago for a day. */
  static HeldCertificate create(Set<String> served, Instant now) {
    try {
      KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
      generator.initialize(new ECGenParameterSpec("secp256r1"));
      KeyPair keys = generator.generateKeyPair();
      List<String> names = served.isEmpty() ? List.of(NAME) : List.copyOf(served);
      byte[] serial = new byte[16];
      new SecureRandom().nextBytes(serial);
      byte[] algorithm = Der.sequence(Der.oid(ECDSA_WITH_SHA256));
      byte[] name = Der.sequence(Der.set(Der.sequence(Der.oid(COMMON_NAME), Der.utf8(SUBJECT))));
      Instant from = now.minus(Duration.ofMinutes(1));
      Instant until = now.plus(Duration.ofDays(1));
      List<byte[]> dnsNames = new ArrayList<>();
      for (String dns : names) {
        dnsNames.add(Der.implicit(2, dns.getBytes(java.nio.charset.StandardCharsets.US_ASCII)));
      }
      byte[] extensions =
          Der.explicit(
              3,
              Der.sequence(
                  Der.sequence(
                      Der.oid(SUBJECT_ALT_NAME),
                      Der.octets(Der.sequence(dnsNames.toArray(byte[][]::new)))),
                  Der.sequence(
                      Der.oid(EXTENDED_KEY_USAGE), Der.octets(Der.sequence(Der.oid(SERVER_AUTH))))));
      byte[] tbs =
          Der.sequence(
              Der.explicit(0, Der.integer(BigInteger.TWO)),
              Der.integer(new BigInteger(1, serial)),
              algorithm,
              name,
              Der.sequence(Der.utcTime(from), Der.utcTime(until)),
              name,
              keys.getPublic().getEncoded(),
              extensions);
      Signature signer = Signature.getInstance("SHA256withECDSA");
      signer.initSign(keys.getPrivate());
      signer.update(tbs);
      byte[] der = Der.sequence(tbs, algorithm, Der.bits(signer.sign()));
      X509Certificate leaf =
          (X509Certificate)
              CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(der));
      return new HeldCertificate(
          CertificateKind.PLACEHOLDER,
          Pem.serial(leaf),
          List.of(leaf),
          keys.getPrivate(),
          Pem.dnsNames(leaf),
          leaf.getNotBefore().toInstant(),
          leaf.getNotAfter().toInstant());
    } catch (Exception impossible) {
      throw new IllegalStateException("this JVM cannot make an EC P-256 placeholder certificate", impossible);
    }
  }
}
