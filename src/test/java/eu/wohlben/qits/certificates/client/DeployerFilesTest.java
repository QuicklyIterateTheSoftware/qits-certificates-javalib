package eu.wohlben.qits.certificates.client;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import eu.wohlben.qits.certificates.client.TestPki.Issued;
import io.smallrye.config.PropertiesConfigSource;
import io.smallrye.config.SmallRyeConfigBuilder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Declared certificate files that do not work stop the service (owner rule: no fallback). The
 * error names the variable and the path. The placeholder is only for a service that names no files
 * and turned the holder on itself.
 */
class DeployerFilesTest {

  private static final String CERT = PublicCertificateHolder.CERT_FILE;
  private static final String KEY = PublicCertificateHolder.KEY_FILE;

  @TempDir Path dir;

  private Path write(String name, String content) throws Exception {
    Path file = dir.resolve(name);
    Files.writeString(file, content, StandardCharsets.US_ASCII);
    return file;
  }

  private static Optional<HeldCertificate> load(Map<String, String> env) {
    return PublicCertificateHolder.fromFiles(
        name -> Optional.ofNullable(env.get(name)), TestPki.access(), Set.of(), TestPki.DOMAIN, Instant.now());
  }

  private static IllegalStateException refused(Map<String, String> env) {
    return assertThrows(IllegalStateException.class, () -> load(env));
  }

  @Test
  void noVariableIsNoCertificate() {
    assertTrue(load(Map.of()).isEmpty());
  }

  @Test
  void aUsablePairIsTaken() throws Exception {
    Issued issued = TestPki.PUBLIC_INTERMEDIATE.leaf(0x3001, Duration.ofDays(30));
    Path cert = write("tls.crt", issued.chainPem());
    Path key = write("tls.key", issued.keyPem());
    HeldCertificate held = load(Map.of(CERT, cert.toString(), KEY, key.toString())).orElseThrow();
    assertEquals(issued.serial(), held.serial());
  }

  @Test
  void halfAPairIsRefused_namingBothVariables() throws Exception {
    Path cert = write("tls.crt", "x");
    String message = refused(Map.of(CERT, cert.toString())).getMessage();
    assertTrue(message.contains(CERT) && message.contains(cert.toString()) && message.contains(KEY), message);
    message = refused(Map.of(KEY, "/run/secrets/qits-tls.key")).getMessage();
    assertTrue(message.contains(KEY) && message.contains("/run/secrets/qits-tls.key") && message.contains(CERT), message);
  }

  @Test
  void aMissingFileIsRefused_namingItsVariableAndPath() throws Exception {
    Issued issued = TestPki.PUBLIC_INTERMEDIATE.leaf(0x3002, Duration.ofDays(30));
    Path cert = write("tls.crt", issued.chainPem());
    String gone = dir.resolve("gone.key").toString();
    String message = refused(Map.of(CERT, cert.toString(), KEY, gone)).getMessage();
    assertTrue(message.contains(KEY + " names " + gone), message);
  }

  @Test
  void anUnusablePairIsRefused_namingBothPaths() throws Exception {
    Issued one = TestPki.PUBLIC_INTERMEDIATE.leaf(0x3003, Duration.ofDays(30));
    Issued other = TestPki.PUBLIC_INTERMEDIATE.leaf(0x3004, Duration.ofDays(30));
    Path cert = write("tls.crt", one.chainPem());
    Path key = write("tls.key", other.keyPem());
    String message = refused(Map.of(CERT, cert.toString(), KEY, key.toString())).getMessage();
    assertTrue(message.contains(cert.toString()) && message.contains(key.toString()), message);
    assertTrue(message.contains("the key does not belong to the certificate"), message);

    Path garbage = write("garbage.crt", "not a certificate");
    message = refused(Map.of(CERT, garbage.toString(), KEY, key.toString())).getMessage();
    assertTrue(message.contains(garbage.toString()), message);
  }

  @Test
  void theStartIsRefused_notServedWithAPlaceholder() throws Exception {
    PublicCertificateHolder holder = holder(Map.of(CERT, "/nonexistent/qits-tls.crt", KEY, "/nonexistent/qits-tls.key"), Optional.empty());
    IllegalStateException refused = assertThrows(IllegalStateException.class, () -> holder.startup(null));
    assertTrue(refused.getMessage().contains("/nonexistent/qits-tls.crt"), refused.getMessage());
  }

  @Test
  void withoutFilesThePlaceholderNeedsTheServicesOwnSwitch() {
    PublicCertificateHolder off = holder(Map.of(), Optional.empty());
    off.startup(null);
    IllegalStateException refused = assertThrows(IllegalStateException.class, off::held);
    assertTrue(refused.getMessage().contains("qits.certificates.client.enabled"), refused.getMessage());

    PublicCertificateHolder on = holder(Map.of(), Optional.of(true));
    try {
      on.startup(null);
      assertEquals(CertificateKind.PLACEHOLDER, on.held().kind());
      assertTrue(!on.ready());
    } finally {
      on.shutdown(null);
    }
  }

  private static PublicCertificateHolder holder(Map<String, String> env, Optional<Boolean> enabled) {
    return holder(env, enabled, false);
  }

  private static PublicCertificateHolder holder(
      Map<String, String> env, Optional<Boolean> enabled, boolean anyPair) {
    PublicCertificateHolder holder = new PublicCertificateHolder();
    holder.config =
        new SmallRyeConfigBuilder()
            .withSources(new PropertiesConfigSource(new HashMap<>(env), "test", 500))
            .build();
    holder.access = TestPki.access();
    holder.settings =
        new ClientConfig() {
          public Optional<Boolean> enabled() {
            return enabled;
          }

          public Optional<String> url() {
            // Nothing listens there: the loop only retries until shutdown.
            return Optional.of("https://127.0.0.1:1/certificates/api/public-certificate");
          }

          public Duration poll() {
            return Duration.ZERO;
          }

          public Duration timeout() {
            return Duration.ofSeconds(1);
          }

          public boolean anyDeployerPair() {
            return anyPair;
          }
        };
    return holder;
  }

  // --- any-deployer-pair (qits-3258): a service every other start depends on --------------------

  private static Optional<HeldCertificate> loadAny(Map<String, String> env) {
    return PublicCertificateHolder.fromFiles(
        name -> Optional.ofNullable(env.get(name)),
        TestPki.access(),
        Set.of("svc.qits." + TestPki.DOMAIN),
        TestPki.DOMAIN,
        Instant.now(),
        true);
  }

  private Map<String, String> files(Issued issued) throws Exception {
    return Map.of(
        CERT, write("any.crt", issued.chainPem()).toString(),
        KEY, write("any.key", issued.keyPem()).toString());
  }

  @Test
  void anExpiredPairStopsTheStartByDefault_andIsServedUntrustedWithTheSwitch() throws Exception {
    Instant now = Instant.now();
    Issued expired =
        TestPki.PUBLIC_INTERMEDIATE.leaf(
            0x3101, now.minus(Duration.ofDays(90)), now.minus(Duration.ofDays(1)), TestPki.NAMES);
    Map<String, String> env = files(expired);
    refused(env);
    HeldCertificate held = loadAny(env).orElseThrow();
    assertEquals(expired.serial(), held.serial());
    assertEquals(CertificateKind.UNTRUSTED, held.kind());
  }

  @Test
  void aSelfSignedPlaceholderForOtherNamesIsServedUntrustedWithTheSwitch() throws Exception {
    Issued placeholder =
        TestPki.STRANGER.leaf(0x3102, Duration.ofDays(30), java.util.List.of("localhost"));
    HeldCertificate held = loadAny(files(placeholder)).orElseThrow();
    assertEquals(CertificateKind.UNTRUSTED, held.kind());
  }

  @Test
  void aTemporaryPairIsServedWhileTheAnchorsAreUnknown() throws Exception {
    // FixedAccess knows the platform CA; with no anchors at all, as before idp could fetch them, the
    // temporary pair is untrusted and still served.
    Issued temporary = TestPki.PLATFORM_CA.leaf(0x3103, Duration.ofDays(30));
    Map<String, String> env = files(temporary);
    TestPki.FixedAccess noAnchors = (TestPki.FixedAccess) TestPki.access();
    noAnchors.anchors = Set.of();
    HeldCertificate held =
        PublicCertificateHolder.fromFiles(
                name -> Optional.ofNullable(env.get(name)),
                noAnchors,
                Set.of(),
                TestPki.DOMAIN,
                Instant.now(),
                true)
            .orElseThrow();
    assertEquals(CertificateKind.UNTRUSTED, held.kind());
  }

  @Test
  void aKeyThatIsNotTheCertificatesStillStopsTheStartWithTheSwitch() throws Exception {
    Issued one = TestPki.PUBLIC_INTERMEDIATE.leaf(0x3104, Duration.ofDays(30));
    Issued other = TestPki.PUBLIC_INTERMEDIATE.leaf(0x3105, Duration.ofDays(30));
    Map<String, String> env =
        Map.of(
            CERT, write("one.crt", one.chainPem()).toString(),
            KEY, write("other.key", other.keyPem()).toString());
    assertThrows(IllegalStateException.class, () -> loadAny(env));
  }

  @Test
  void withTheSwitchTheReadinessCheckIsUpWhateverIsHeld_andWellnessSaysTheTruth() throws Exception {
    Instant now = Instant.now();
    Issued expired =
        TestPki.PUBLIC_INTERMEDIATE.leaf(
            0x3106, now.minus(Duration.ofDays(90)), now.minus(Duration.ofDays(1)), TestPki.NAMES);
    Map<String, String> env = files(expired);
    PublicCertificateHolder holder = holder(env, Optional.of(false), true);
    holder.startup(null);
    holder.serveInMemory();
    assertEquals(CertificateKind.UNTRUSTED, holder.held().kind());
    PublicCertificateCheck readiness = new PublicCertificateCheck();
    readiness.holder = holder;
    assertEquals(
        org.eclipse.microprofile.health.HealthCheckResponse.Status.UP, readiness.call().getStatus());
    PublicCertificateHeldCheck wellness = new PublicCertificateHeldCheck();
    wellness.holder = holder;
    assertEquals(
        org.eclipse.microprofile.health.HealthCheckResponse.Status.DOWN, wellness.call().getStatus());

    PublicCertificateHolder strict = holder(files(TestPki.selfSigned(0x3107)), Optional.of(false));
    strict.startup(null);
    strict.serveInMemory();
    PublicCertificateCheck strictReadiness = new PublicCertificateCheck();
    strictReadiness.holder = strict;
    assertEquals(
        org.eclipse.microprofile.health.HealthCheckResponse.Status.DOWN,
        strictReadiness.call().getStatus(),
        "the default is unchanged");
  }
}
