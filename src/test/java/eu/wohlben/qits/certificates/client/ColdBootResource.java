package eu.wohlben.qits.certificates.client;

import io.quarkus.test.common.QuarkusTestResourceLifecycleManager;
import java.util.Map;

/**
 * A cold boot: the deployer named certificate files that cannot be read, and qits-certificates
 * holds nothing yet (503).
 */
public class ColdBootResource implements QuarkusTestResourceLifecycleManager {

  static volatile FakeCertificates certificates;

  @Override
  public Map<String, String> start() {
    try {
      certificates = new FakeCertificates();
      return Map.of(
          "QITS_TLS_CERT_FILE", "/nonexistent/qits-tls.crt",
          "QITS_TLS_KEY_FILE", "/nonexistent/qits-tls.key",
          "QITS_SERVED_HOSTS", "svc.qits.example.test",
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
