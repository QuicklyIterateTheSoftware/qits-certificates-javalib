package eu.wohlben.qits.certificates.client;

import java.security.PrivateKey;
import java.security.cert.CertPathValidator;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Set;

/**
 * A certificate with its key, read and checked. {@link #toString()} never prints the key.
 *
 * @param kind public, temporary, untrusted (a deployer file only) or the placeholder
 * @param serial the canonical serial: lower-case hex, no leading zeros
 * @param chain the leaf first, then its intermediates
 * @param key the leaf's private key
 * @param names the leaf's DNS names, lower case
 */
public record HeldCertificate(
    CertificateKind kind,
    String serial,
    List<X509Certificate> chain,
    PrivateKey key,
    Set<String> names,
    Instant notBefore,
    Instant notAfter) {

  /** A new certificate is fetched this long before the held one ends (qits-3258). */
  public static final Duration RENEW_BEFORE = Duration.ofDays(7);

  public HeldCertificate {
    chain = List.copyOf(chain);
    names = Set.copyOf(names);
  }

  /** Why a certificate is not taken. The message never holds key material. */
  public static final class Refused extends Exception {
    Refused(String reason) {
      super(reason, null, false, false);
    }
  }

  public X509Certificate leaf() {
    return chain.getFirst();
  }

  /** The chain as PEM, leaf first. */
  public String chainPem() {
    return Pem.chain(chain);
  }

  /** The key as PKCS#8 PEM. Hand it only to the TLS listener. */
  public String keyPem() {
    return Pem.pkcs8(key);
  }

  /** Whether {@code now} lies inside the validity. */
  public boolean live(Instant now) {
    return !now.isBefore(notBefore) && now.isBefore(notAfter);
  }

  /** Whether {@code now} is at or past {@code notAfter} − {@link #RENEW_BEFORE}. */
  public boolean due(Instant now) {
    return !now.isBefore(notAfter.minus(RENEW_BEFORE));
  }

  /** Trusted by platform clients and valid now. */
  public boolean usable(Instant now) {
    return kind.trusted() && live(now);
  }

  @Override
  public String toString() {
    return "HeldCertificate[" + kind + " " + serial + ", " + names.size() + " names, until " + notAfter + "]";
  }

  /** Where a certificate came from, which decides what is refused outright. */
  enum Origin {
    /** qits-certificates' answer: it must chain to a public root or a platform anchor. */
    ANSWER,
    /** The deployer's files: served even when it chains to neither, as {@code UNTRUSTED}. */
    FILES
  }

  /**
   * Reads and checks a chain and key. The rules, in order:
   *
   * <ol>
   *   <li>the chain and the key read, and the key belongs to the leaf;
   *   <li>{@code serial}, when given, is the leaf's;
   *   <li>the leaf is valid at {@code now};
   *   <li>the leaf carries DNS names, all inside {@code domain} when one is known;
   *   <li>the leaf covers at least one of {@code served}, when any are known;
   *   <li>its kind: {@code PUBLIC} when the chain validates to {@code publicRoots} and nobody
   *       said temporary; {@code TEMPORARY} when it validates to {@code anchors} (or to a public
   *       root while {@code temporary} is set); else {@code UNTRUSTED}, which only {@link
   *       Origin#FILES} may be.
   * </ol>
   */
  static HeldCertificate check(
      String chainPem,
      String keyPem,
      String serial,
      boolean temporary,
      Origin origin,
      Set<TrustAnchor> publicRoots,
      Set<TrustAnchor> anchors,
      String domain,
      Set<String> served,
      Instant now)
      throws Refused {
    List<X509Certificate> chain;
    PrivateKey key;
    try {
      chain = Pem.chain(chainPem);
      key = Pem.key(keyPem);
    } catch (IllegalArgumentException unreadable) {
      throw new Refused(unreadable.getMessage());
    }
    X509Certificate leaf = chain.getFirst();
    String own = Pem.serial(leaf);
    String claimed = Pem.canonicalSerial(serial);
    if (claimed != null && !claimed.equals(own)) {
      throw new Refused("the answer names serial " + claimed + " and the certificate is " + own);
    }
    if (!Pem.matches(key, leaf)) {
      throw new Refused("the key does not belong to the certificate");
    }
    Instant notBefore = leaf.getNotBefore().toInstant();
    Instant notAfter = leaf.getNotAfter().toInstant();
    if (now.isBefore(notBefore) || !now.isBefore(notAfter)) {
      throw new Refused("it is not valid now (" + notBefore + " to " + notAfter + ")");
    }
    Set<String> names = Pem.dnsNames(leaf);
    if (names.isEmpty()) {
      throw new Refused("it carries no DNS name");
    }
    String zone = domain == null ? "" : ServedNames.normal(domain);
    if (!zone.isEmpty()) {
      for (String name : names) {
        if (!name.equals(zone) && !name.endsWith("." + zone)) {
          throw new Refused("it carries " + name + ", which is outside " + zone);
        }
      }
    }
    if (!served.isEmpty() && served.stream().noneMatch(host -> ServedNames.covers(names, host))) {
      throw new Refused("it covers none of the names this service serves");
    }
    CertificateKind kind;
    boolean publicChain = validates(chain, publicRoots, now);
    if (publicChain && !temporary) {
      kind = CertificateKind.PUBLIC;
    } else if (publicChain || validates(chain, anchors, now)) {
      kind = CertificateKind.TEMPORARY;
    } else if (origin == Origin.FILES) {
      kind = CertificateKind.UNTRUSTED;
    } else {
      throw new Refused("it chains to neither a public root nor a platform anchor");
    }
    return new HeldCertificate(kind, own, chain, key, names, notBefore, notAfter);
  }

  /**
   * The deployer's pair with no check but that it reads and its key belongs to the leaf: served as
   * {@code UNTRUSTED} (any-deployer-pair).
   */
  static HeldCertificate anyPair(String chainPem, String keyPem) throws Refused {
    List<X509Certificate> chain;
    PrivateKey key;
    try {
      chain = Pem.chain(chainPem);
      key = Pem.key(keyPem);
    } catch (IllegalArgumentException unreadable) {
      throw new Refused(unreadable.getMessage());
    }
    X509Certificate leaf = chain.getFirst();
    if (!Pem.matches(key, leaf)) {
      throw new Refused("the key does not belong to the certificate");
    }
    return new HeldCertificate(
        CertificateKind.UNTRUSTED,
        Pem.serial(leaf),
        chain,
        key,
        Pem.dnsNames(leaf),
        leaf.getNotBefore().toInstant(),
        leaf.getNotAfter().toInstant());
  }

  /** Whether {@code chain} validates to one of {@code roots} at {@code now} (PKIX, no revocation). */
  static boolean validates(List<X509Certificate> chain, Set<TrustAnchor> roots, Instant now) {
    if (roots == null || roots.isEmpty()) {
      return false;
    }
    try {
      List<X509Certificate> path = new ArrayList<>(chain);
      X509Certificate last = path.getLast();
      // A root sent along is not part of the path.
      if (path.size() > 1 && last.getSubjectX500Principal().equals(last.getIssuerX500Principal())) {
        path.removeLast();
      }
      PKIXParameters parameters = new PKIXParameters(roots);
      parameters.setRevocationEnabled(false);
      parameters.setDate(Date.from(now));
      CertPathValidator.getInstance("PKIX")
          .validate(CertificateFactory.getInstance("X.509").generateCertPath(path), parameters);
      return true;
    } catch (Exception untrusted) {
      return false;
    }
  }
}
