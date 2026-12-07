package eu.wohlben.qits.certificates.client;

import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Base64;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * PEM in and out, and the checks on a certificate and its key. No message here ever holds key
 * material: a key that does not read is named only by its kind.
 */
final class Pem {

  private Pem() {}

  private static final Pattern KEY_BLOCK =
      Pattern.compile(
          "-----BEGIN ((?:EC |RSA )?PRIVATE KEY)-----([A-Za-z0-9+/=\\s]+)-----END \\1-----");

  private static final String EC_PUBLIC_KEY = "1.2.840.10045.2.1";

  private static final String RSA_ENCRYPTION = "1.2.840.113549.1.1.1";

  /** Every certificate in {@code pem}, in order; at least one. */
  static List<X509Certificate> chain(String pem) {
    if (pem == null || pem.isBlank()) {
      throw new IllegalArgumentException("no certificate");
    }
    if (pem.length() > CertificatesApi.MAX_BODY) {
      throw new IllegalArgumentException("the chain is longer than " + CertificatesApi.MAX_BODY + " characters");
    }
    try {
      Collection<? extends Certificate> read =
          CertificateFactory.getInstance("X.509")
              .generateCertificates(new ByteArrayInputStream(pem.getBytes(StandardCharsets.US_ASCII)));
      if (read.isEmpty()) {
        throw new IllegalArgumentException("no certificate in the chain");
      }
      return read.stream().map(X509Certificate.class::cast).toList();
    } catch (IllegalArgumentException empty) {
      throw empty;
    } catch (Exception unreadable) {
      throw new IllegalArgumentException("the chain is not PEM X.509");
    }
  }

  /**
   * The private key in {@code pem}: PKCS#8 ({@code PRIVATE KEY}), SEC1 ({@code EC PRIVATE KEY}, as
   * acme4j writes it) or PKCS#1 ({@code RSA PRIVATE KEY}).
   */
  static PrivateKey key(String pem) {
    if (pem == null) {
      throw new IllegalArgumentException("no key");
    }
    if (pem.length() > 2 * Der.MAX_INPUT) {
      throw new IllegalArgumentException("the key is longer than " + 2 * Der.MAX_INPUT + " characters");
    }
    Matcher block = KEY_BLOCK.matcher(pem);
    if (!block.find()) {
      throw new IllegalArgumentException("the key is not a PEM private key");
    }
    String kind = block.group(1);
    byte[] der;
    try {
      der = Base64.getMimeDecoder().decode(block.group(2).replaceAll("\\s", ""));
    } catch (IllegalArgumentException notBase64) {
      throw new IllegalArgumentException("the key is not base64");
    }
    try {
      return switch (kind) {
        case "EC PRIVATE KEY" -> generate("EC", pkcs8FromSec1(der));
        case "RSA PRIVATE KEY" -> generate("RSA", pkcs8(Der.sequence(Der.oid(RSA_ENCRYPTION), Der.nul()), der));
        default -> pkcs8Any(der);
      };
    } catch (Exception unreadable) {
      throw new IllegalArgumentException("the key is not a usable " + kind);
    }
  }

  private static PrivateKey pkcs8Any(byte[] der) throws Exception {
    Exception last = null;
    for (String algorithm : new String[] {"EC", "RSA"}) {
      try {
        return generate(algorithm, der);
      } catch (Exception wrongAlgorithm) {
        last = wrongAlgorithm;
      }
    }
    throw last;
  }

  private static PrivateKey generate(String algorithm, byte[] pkcs8) throws Exception {
    return KeyFactory.getInstance(algorithm).generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
  }

  /** SEC1 {@code ECPrivateKey} into PKCS#8, with the curve its {@code [0]} parameters name. */
  private static byte[] pkcs8FromSec1(byte[] sec1) {
    List<Der.Element> outer = Der.read(sec1);
    if (outer.size() != 1 || outer.getFirst().tag() != Der.SEQUENCE) {
      throw new IllegalArgumentException("not SEC1");
    }
    byte[] curve = null;
    for (Der.Element element : Der.read(outer.getFirst().content())) {
      if (element.tag() == 0xa0) {
        curve = Der.read(element.content()).getFirst().encoded();
      }
    }
    if (curve == null) {
      throw new IllegalArgumentException("the SEC1 key names no curve");
    }
    return pkcs8(Der.sequence(Der.oid(EC_PUBLIC_KEY), curve), sec1);
  }

  private static byte[] pkcs8(byte[] algorithm, byte[] key) {
    return Der.sequence(Der.integer(BigInteger.ZERO), algorithm, Der.octets(key));
  }

  static String certificate(X509Certificate certificate) {
    try {
      return block("CERTIFICATE", certificate.getEncoded());
    } catch (Exception unencodable) {
      throw new IllegalStateException("a certificate cannot be encoded", unencodable);
    }
  }

  static String chain(List<X509Certificate> chain) {
    StringBuilder pem = new StringBuilder();
    for (X509Certificate certificate : chain) {
      pem.append(certificate(certificate));
    }
    return pem.toString();
  }

  /** The key as PKCS#8 PEM, which Vert.x reads from any provider's key. */
  static String pkcs8(PrivateKey key) {
    return block("PRIVATE KEY", key.getEncoded());
  }

  static String block(String type, byte[] der) {
    return "-----BEGIN "
        + type
        + "-----\n"
        + Base64.getMimeEncoder(64, new byte[] {'\n'}).encodeToString(der)
        + "\n-----END "
        + type
        + "-----\n";
  }

  /** Whether {@code key} is the private half of {@code leaf}'s public key: a probe signature. */
  static boolean matches(PrivateKey key, X509Certificate leaf) {
    String algorithm =
        switch (leaf.getPublicKey().getAlgorithm()) {
          case "EC" -> "SHA256withECDSA";
          case "RSA" -> "SHA256withRSA";
          default -> null;
        };
    if (algorithm == null || !leaf.getPublicKey().getAlgorithm().equals(key.getAlgorithm())) {
      return false;
    }
    try {
      byte[] probe = "qits-certificates-client key probe".getBytes(StandardCharsets.US_ASCII);
      Signature sign = Signature.getInstance(algorithm);
      sign.initSign(key);
      sign.update(probe);
      byte[] signature = sign.sign();
      Signature verify = Signature.getInstance(algorithm);
      verify.initVerify(leaf.getPublicKey());
      verify.update(probe);
      return verify.verify(signature);
    } catch (Exception unusable) {
      return false;
    }
  }

  /** The leaf's DNS names, lower case, in order. */
  static Set<String> dnsNames(X509Certificate leaf) {
    Set<String> names = new LinkedHashSet<>();
    try {
      Collection<List<?>> alternatives = leaf.getSubjectAlternativeNames();
      if (alternatives != null) {
        for (List<?> entry : alternatives) {
          if (Integer.valueOf(2).equals(entry.getFirst())) {
            names.add(entry.get(1).toString().toLowerCase(Locale.ROOT));
          }
        }
      }
    } catch (Exception unreadable) {
      return Set.of();
    }
    return names;
  }

  /**
   * The canonical serial: lower-case hex of the unsigned value, no leading zeros, as
   * qits-certificates writes it ({@code serialNumber.toString(16)}).
   */
  static String serial(X509Certificate certificate) {
    return certificate.getSerialNumber().toString(16);
  }

  /** {@code text} in the canonical form: quotes, {@code W/}, case and leading zeros dropped. */
  static String canonicalSerial(String text) {
    if (text == null) {
      return null;
    }
    String value = text.strip();
    if (value.startsWith("W/")) {
      value = value.substring(2);
    }
    value = value.replace("\"", "").strip().toLowerCase(Locale.ROOT);
    if (value.isEmpty()) {
      return null;
    }
    try {
      return new BigInteger(value, 16).toString(16);
    } catch (NumberFormatException notHex) {
      return value;
    }
  }
}
