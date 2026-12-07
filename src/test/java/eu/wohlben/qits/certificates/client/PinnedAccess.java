package eu.wohlben.qits.certificates.client;

import eu.wohlben.qits.trust.BearerSource;
import jakarta.enterprise.context.ApplicationScoped;
import java.security.cert.TrustAnchor;
import java.util.Set;
import javax.net.ssl.X509TrustManager;

/**
 * The suite's {@link CertificatesAccess}: the test PKI's roots and platform CA, a fixed bearer. It
 * replaces the default bean {@link PlatformAccess}, as a service's own bean would.
 */
@ApplicationScoped
public class PinnedAccess implements CertificatesAccess {

  private final CertificatesAccess pinned = TestPki.access();

  @Override
  public BearerSource.Lookup bearer(boolean fresh) {
    return pinned.bearer(fresh);
  }

  @Override
  public X509TrustManager apiTrust() {
    return pinned.apiTrust();
  }

  @Override
  public Set<TrustAnchor> publicRoots() {
    return pinned.publicRoots();
  }

  @Override
  public Set<TrustAnchor> platformAnchors() {
    return pinned.platformAnchors();
  }
}
