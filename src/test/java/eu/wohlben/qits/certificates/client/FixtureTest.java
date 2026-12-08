package eu.wohlben.qits.certificates.client;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;

import io.quarkus.arc.ClientProxy;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import jakarta.inject.Inject;
import org.junit.jupiter.api.Test;

/** A test class that names the profile gets the fixture. */
@QuarkusTest
@TestProfile(FixtureProfile.class)
class FixtureTest {

  @Inject CertificatesAccess access;

  @Test
  void theProfileSelectsTheFixture() {
    assertInstanceOf(FixedCertificatesAccess.class, ClientProxy.unwrap(access));
    assertEquals(FixtureProfile.BEARER, access.bearer(false).token());
  }
}
