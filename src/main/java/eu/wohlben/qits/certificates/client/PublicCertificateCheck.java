package eu.wohlben.qits.certificates.client;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import org.eclipse.microprofile.health.HealthCheck;
import org.eclipse.microprofile.health.HealthCheckResponse;
import org.eclipse.microprofile.health.HealthCheckResponseBuilder;
import org.eclipse.microprofile.health.Readiness;

/**
 * Readiness {@value #NAME}: DOWN while the TLS listener serves the placeholder, an untrusted file
 * or an expired certificate. Under a start-first update the old task keeps serving until the new
 * one is ready. UP while nothing uses the holder.
 */
@Readiness
@ApplicationScoped
public class PublicCertificateCheck implements HealthCheck {

  public static final String NAME = "public-certificate";

  @Inject PublicCertificateHolder holder;

  @Override
  public HealthCheckResponse call() {
    HealthCheckResponseBuilder response = HealthCheckResponse.named(NAME).status(holder.ready());
    if (!holder.inUse()) {
      return response.withData("state", "not in use").build();
    }
    HeldCertificate held = holder.held();
    return response
        .withData("kind", held.kind().name())
        .withData("serial", held.serial())
        .withData("notAfter", held.notAfter().toString())
        .build();
  }
}
