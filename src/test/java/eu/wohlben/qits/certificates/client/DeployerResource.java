package eu.wohlben.qits.certificates.client;

import eu.wohlben.qits.certificates.client.TestPki.Issued;
import io.quarkus.test.common.QuarkusTestResourceLifecycleManager;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Map;

/**
 * What the deployer hands a {@code tls: wildcard} service: the two files, the serial and the
 * served names, at run time only. Also starts the fake qits-certificates and points the holder at
 * it, serving the same certificate as the files.
 */
public class DeployerResource implements QuarkusTestResourceLifecycleManager {

  static final String SERVED = "svc.qits.example.test,svc.dev.acme.example.test";

  static volatile FakeCertificates certificates;

  static volatile Issued deployed;

  private Path directory;

  @Override
  public Map<String, String> start() {
    try {
      deployed = TestPki.PUBLIC_INTERMEDIATE.leaf(0x1001, Duration.ofDays(60));
      directory = Files.createTempDirectory("qits-tls");
      Path cert = directory.resolve("qits-tls.crt");
      Path key = directory.resolve("qits-tls.key");
      Files.writeString(cert, deployed.chainPem(), StandardCharsets.US_ASCII);
      Files.writeString(key, deployed.keyPem(), StandardCharsets.US_ASCII);
      certificates = new FakeCertificates();
      certificates.serve(deployed, false);
      return Map.of(
          "QITS_TLS_CERT_FILE", cert.toString(),
          "QITS_TLS_KEY_FILE", key.toString(),
          "QITS_RESOURCE_CERTIFICATE_SERIAL", deployed.serial(),
          "QITS_SERVED_HOSTS", SERVED,
          "QITS_DOMAIN", TestPki.DOMAIN,
          "qits.certificates.client.url", certificates.url());
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }

  @Override
  public void stop() {
    if (certificates != null) {
      certificates.close();
    }
  }
}
