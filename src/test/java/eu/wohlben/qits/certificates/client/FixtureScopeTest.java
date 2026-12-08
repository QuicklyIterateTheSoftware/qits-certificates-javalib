package eu.wohlben.qits.certificates.client;

import static org.junit.jupiter.api.Assertions.assertInstanceOf;

import io.quarkus.arc.ClientProxy;
import io.quarkus.test.junit.QuarkusTest;
import jakarta.inject.Inject;
import org.junit.jupiter.api.Test;

/**
 * A test class without the profile keeps the module's own bean (here the suite's {@link
 * PinnedAccess}; in a service without one, {@link PlatformAccess}): the fixture is not global.
 */
@QuarkusTest
class FixtureScopeTest {

  @Inject CertificatesAccess access;

  @Test
  void withoutTheProfileTheFixtureIsOff() {
    assertInstanceOf(PinnedAccess.class, ClientProxy.unwrap(access));
  }
}
