package eu.wohlben.qits.certificates.client;

import io.quarkus.test.common.QuarkusTestResourceLifecycleManager;
import java.util.Map;

/**
 * A cold boot of a service that turned the holder on itself: no certificate files are named, and
 * qits-certificates holds nothing yet (503). The one case that starts with the placeholder.
 */
public class ColdBootResource implements QuarkusTestResourceLifecycleManager {

  static volatile FakeCertificates certificates;

  @Override
  public Map<String, String> start() {
    try {
      certificates = new FakeCertificates();
      return Map.of(
          "qits.certificates.client.enabled", "true",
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
