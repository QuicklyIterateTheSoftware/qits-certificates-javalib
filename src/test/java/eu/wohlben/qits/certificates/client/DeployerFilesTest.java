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

          public String url() {
            // Nothing listens there: the loop only retries until shutdown.
            return "https://127.0.0.1:1/certificates/api/public-certificate";
          }

          public Duration poll() {
            return Duration.ZERO;
          }

          public Duration timeout() {
            return Duration.ofSeconds(1);
          }
        };
    return holder;
  }
}
