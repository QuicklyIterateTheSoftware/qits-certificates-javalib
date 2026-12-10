package eu.wohlben.qits.certificates.client;

import io.smallrye.health.api.Wellness;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import org.eclipse.microprofile.health.HealthCheck;
import org.eclipse.microprofile.health.HealthCheckResponse;
import org.eclipse.microprofile.health.HealthCheckResponseBuilder;

/**
 * Wellness check {@value #NAME} ({@code /q/health/well}, qits-3258): DOWN while the held
 * certificate is not one platform clients trust and valid now (the placeholder, an untrusted or
 * expired file). The same judgement as readiness {@link PublicCertificateCheck}, kept visible for a
 * service whose readiness does not judge it ({@code qits.certificates.client.any-deployer-pair}).
 * UP while nothing uses the holder.
 */
@Wellness
@ApplicationScoped
public class PublicCertificateHeldCheck implements HealthCheck {

  public static final String NAME = "public-certificate-held";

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
