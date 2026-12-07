package eu.wohlben.qits.certificates.client;

import java.time.Instant;
import java.util.Set;

/**
 * Whether a checked certificate replaces the one held. A pure function, so every rule is tested
 * without a server.
 */
final class Acceptance {

  private Acceptance() {}

  enum Verdict {
    /** Swap it in. */
    TAKE,
    /** It is the certificate held. */
    SAME,
    /** It is fine, but the held one serves every name: no swap (the SAN rule). */
    IGNORE,
    /** It must not replace the held one. */
    REFUSE
  }

  record Decision(Verdict verdict, String reason) {
    static Decision of(Verdict verdict, String reason) {
      return new Decision(verdict, reason);
    }
  }

  /**
   * The rules:
   *
   * <ol>
   *   <li>the same serial is {@code SAME};
   *   <li>when nothing usable is held (the placeholder, an untrusted file, or an expired
   *       certificate), any checked certificate is taken, a temporary one too;
   *   <li>a temporary one is held: a public one replaces it at once; a temporary one only when it
   *       ends later;
   *   <li>a public one is held: a temporary one is never taken; a public one that ends no later is
   *       refused; one that ends later is taken when {@code renew} is set (an event or the
   *       deadline asked for it), when the held one is due ({@code notAfter} − 7 days), when no
   *       served names are known, or when it covers a served name the held one does not.
   *       Otherwise it is ignored.
   * </ol>
   */
  static Decision decide(
      HeldCertificate held, HeldCertificate candidate, Set<String> served, Instant now, boolean renew) {
    if (held.serial().equals(candidate.serial())) {
      return Decision.of(Verdict.SAME, "it is the certificate held");
    }
    if (!held.usable(now)) {
      return Decision.of(Verdict.TAKE, "nothing usable is held (" + held.kind() + ")");
    }
    if (held.kind() == CertificateKind.TEMPORARY) {
      if (candidate.kind() == CertificateKind.PUBLIC) {
        return Decision.of(Verdict.TAKE, "a public certificate replaces the temporary one");
      }
      if (candidate.notAfter().isAfter(held.notAfter())) {
        return Decision.of(Verdict.TAKE, "a temporary certificate that ends later");
      }
      return Decision.of(Verdict.REFUSE, "it ends no later than the temporary one held");
    }
    if (candidate.kind() != CertificateKind.PUBLIC) {
      return Decision.of(
          Verdict.REFUSE, "it is " + candidate.kind() + " and a public certificate is held");
    }
    if (!candidate.notAfter().isAfter(held.notAfter())) {
      return Decision.of(
          Verdict.REFUSE,
          "it ends no later than the held " + held.serial() + " (" + held.notAfter() + ")");
    }
    if (renew) {
      return Decision.of(Verdict.TAKE, "a newer certificate was asked for");
    }
    if (held.due(now)) {
      return Decision.of(Verdict.TAKE, "the held certificate ends within 7 days");
    }
    if (ServedNames.addsServedName(served, held.names(), candidate.names())) {
      return Decision.of(
          Verdict.TAKE,
          served.isEmpty()
              ? "no served names are known, so every newer certificate is taken"
              : "it covers a served name the held one does not");
    }
    return Decision.of(Verdict.IGNORE, "the held certificate covers every served name");
  }
}
