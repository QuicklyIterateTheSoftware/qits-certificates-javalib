package eu.wohlben.qits.certificates.client;

import io.smallrye.health.api.Wellness;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import org.eclipse.microprofile.health.HealthCheck;
import org.eclipse.microprofile.health.HealthCheckResponse;
import org.eclipse.microprofile.health.HealthCheckResponseBuilder;

/**
 * Wellness check {@value #NAME} ({@code /q/health/well}, qits-3258): DOWN only when the held
 * certificate ends within 7 days, or has ended, and the last fetch from qits-certificates failed.
 * Not a readiness check: the held certificate is still served, and a restart would not renew it. UP
 * while nothing uses the holder.
 */
@Wellness
@ApplicationScoped
public class PublicCertificateRenewalCheck implements HealthCheck {

  public static final String NAME = "public-certificate-renewal";

  @Inject PublicCertificateHolder holder;

  @Override
  public HealthCheckResponse call() {
    HealthCheckResponseBuilder response =
        HealthCheckResponse.named(NAME).status(!holder.renewalAtRisk());
    if (!holder.inUse()) {
      return response.withData("state", "not in use").build();
    }
    HeldCertificate held = holder.held();
    return response
        .withData("serial", held.serial())
        .withData("notAfter", held.notAfter().toString())
        .build();
  }
}
