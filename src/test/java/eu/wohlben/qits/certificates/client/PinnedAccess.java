package eu.wohlben.qits.certificates.client;

import eu.wohlben.qits.trust.BearerSource;
import io.quarkus.runtime.StartupEvent;
import jakarta.annotation.Priority;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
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

  /** Set by the first observer of the start, before the holder's own. */
  static volatile boolean started;

  /** Whether a bearer was asked for before the application had started (qits-3258). */
  static volatile boolean askedBeforeStart;

  static void started(@Observes @Priority(1) StartupEvent ignored) {
    started = true;
  }

  @Override
  public BearerSource.Lookup bearer(boolean fresh) {
    if (!started) {
      askedBeforeStart = true;
    }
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
