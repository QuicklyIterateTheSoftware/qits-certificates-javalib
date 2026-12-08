package eu.wohlben.qits.certificates.client;

import io.quarkus.test.junit.QuarkusTestProfile;
import java.util.Set;

/** Selects {@link FixedCertificatesAccess} for the test classes that name this profile. */
public class FixtureProfile implements QuarkusTestProfile {

  static final String BEARER = "fixture-bearer";

  public FixtureProfile() {
    CertificatesAccess pki = TestPki.access();
    FixedCertificatesAccess.use(BEARER, pki.apiTrust(), pki.publicRoots(), pki.platformAnchors());
  }

  @Override
  public Set<Class<?>> getEnabledAlternatives() {
    return Set.of(FixedCertificatesAccess.class);
  }
}
