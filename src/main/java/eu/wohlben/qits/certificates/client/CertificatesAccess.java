package eu.wohlben.qits.certificates.client;

import eu.wohlben.qits.trust.BearerSource;
import java.security.cert.TrustAnchor;
import java.util.Set;
import javax.net.ssl.X509TrustManager;

/**
 * What the holder needs to reach qits-certificates and to judge an answer. The default bean,
 * {@link PlatformAccess}, takes everything from qits-trust-core and the JDK. A test selects
 * {@link FixedCertificatesAccess} through a test profile, which keeps the swap to that profile.
 */
public interface CertificatesAccess {

  /** The service's own bearer ({@code qits:system}); {@code fresh} mints a new one after a 401. */
  BearerSource.Lookup bearer(boolean fresh);

  /**
   * Checks the server certificate of qits-certificates' TLS port (qits-3607): the public CAs, for
   * the public certificate it serves once one exists, and the platform anchors, for the
   * platform-CA one it serves for the same host name until then.
   */
  X509TrustManager apiTrust();

  /** The roots a public certificate chains to: the JDK's trust store. */
  Set<TrustAnchor> publicRoots();

  /** The platform anchors, which a temporary certificate chains to. */
  Set<TrustAnchor> platformAnchors();
}
