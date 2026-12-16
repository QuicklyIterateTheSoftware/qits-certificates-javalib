package eu.wohlben.qits.certificates.client;

import eu.wohlben.qits.trust.BearerSource;
import eu.wohlben.qits.trust.OidcBearerSource;
import eu.wohlben.qits.trust.PlatformTrust;
import io.quarkus.arc.DefaultBean;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import java.security.KeyStore;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.util.HashSet;
import java.util.Set;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;

/**
 * The production {@link CertificatesAccess}: the bearer of the {@code qits} oidc client (client
 * credentials through qits-idp, qits-trust-core's {@link OidcBearerSource}), the live platform
 * anchors ({@link PlatformTrust}), and the JDK's own trust store, as the native image embeds it.
 */
@DefaultBean
@ApplicationScoped
public class PlatformAccess implements CertificatesAccess {

  @Inject OidcBearerSource bearer;

  @Inject PlatformTrust trust;

  private volatile Set<TrustAnchor> jdk;

  @Override
  public BearerSource.Lookup bearer(boolean fresh) {
    return fresh ? bearer.refresh() : bearer.lookup();
  }

  @Override
  public X509TrustManager apiTrust() {
    return trust.trustManager();
  }

  @Override
  public Set<TrustAnchor> publicRoots() {
    Set<TrustAnchor> roots = jdk;
    if (roots == null) {
      roots = jdkRoots();
      jdk = roots;
    }
    return roots;
  }

  @Override
  public Set<TrustAnchor> platformAnchors() {
    Set<TrustAnchor> anchors = new HashSet<>();
    for (X509Certificate anchor : trust.anchors()) {
      anchors.add(new TrustAnchor(anchor, null));
    }
    return anchors;
  }

  /** The JDK's default trust store; built at run time, never at image build. */
  static Set<TrustAnchor> jdkRoots() {
    try {
      TrustManagerFactory factory =
          TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
      factory.init((KeyStore) null);
      Set<TrustAnchor> roots = new HashSet<>();
      for (TrustManager manager : factory.getTrustManagers()) {
        if (manager instanceof X509TrustManager x509) {
          for (X509Certificate root : x509.getAcceptedIssuers()) {
            roots.add(new TrustAnchor(root, null));
          }
        }
      }
      return Set.copyOf(roots);
    } catch (Exception unreadable) {
      throw new IllegalStateException("the JDK's trust store cannot be read", unreadable);
    }
  }
}
