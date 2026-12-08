package eu.wohlben.qits.certificates.client;

import eu.wohlben.qits.trust.BearerSource;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Alternative;
import java.security.cert.TrustAnchor;
import java.util.Set;
import javax.net.ssl.X509TrustManager;

/**
 * A test fixture: a {@link CertificatesAccess} with fixed values, in place of {@link
 * PlatformAccess}. It is an alternative without a priority, so it is off in every build until a
 * test selects it. That keeps it to the tests that ask for it:
 *
 * <pre>{@code
 * public class CertificatesProfile implements QuarkusTestProfile {
 *   public CertificatesProfile() {
 *     FixedCertificatesAccess.use("test-bearer", TestCa.trust(), Set.of(TestCa.ANCHOR), Set.of());
 *   }
 *   public Set<Class<?>> getEnabledAlternatives() {
 *     return Set.of(FixedCertificatesAccess.class);
 *   }
 * }
 *
 * @QuarkusTest
 * @TestProfile(CertificatesProfile.class)
 * class MemoryCertificateTest { ... }
 * }</pre>
 *
 * <p>Every other {@code @QuarkusTest} of the module keeps the default. Selected without {@link
 * #use}, each call fails.
 */
@Alternative
@ApplicationScoped
public class FixedCertificatesAccess implements CertificatesAccess {

  private record Values(
      String bearer, X509TrustManager apiTrust, Set<TrustAnchor> publicRoots, Set<TrustAnchor> platformAnchors) {}

  private static volatile Values values;

  /**
   * Sets what the fixture answers: the bearer it sends, the trust for qits-certificates' server,
   * the roots of a public certificate and the platform anchors. The last call wins.
   */
  public static void use(
      String bearer, X509TrustManager apiTrust, Set<TrustAnchor> publicRoots, Set<TrustAnchor> platformAnchors) {
    values = new Values(bearer, apiTrust, Set.copyOf(publicRoots), Set.copyOf(platformAnchors));
  }

  private static Values values() {
    Values current = values;
    if (current == null) {
      throw new IllegalStateException(
          "FixedCertificatesAccess is selected, but FixedCertificatesAccess.use(...) was not called");
    }
    return current;
  }

  @Override
  public BearerSource.Lookup bearer(boolean fresh) {
    return BearerSource.Lookup.of(values().bearer());
  }

  @Override
  public X509TrustManager apiTrust() {
    return values().apiTrust();
  }

  @Override
  public Set<TrustAnchor> publicRoots() {
    return values().publicRoots();
  }

  @Override
  public Set<TrustAnchor> platformAnchors() {
    return values().platformAnchors();
  }
}
