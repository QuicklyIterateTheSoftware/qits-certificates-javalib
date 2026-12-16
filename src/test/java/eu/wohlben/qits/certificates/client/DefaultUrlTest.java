package eu.wohlben.qits.certificates.client;

import static org.junit.jupiter.api.Assertions.assertEquals;

import io.smallrye.config.PropertiesConfigSource;
import io.smallrye.config.SmallRyeConfigBuilder;
import java.time.Duration;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;

/**
 * qits-3607: qits-certificates serves on one TLS port, and the holder reaches it by its service
 * host name under {@code QITS_DOMAIN}, never by the retired {@code <env>-qits-certificates:8443}.
 */
class DefaultUrlTest {

  private static final String DEFAULT =
      "https://certificates.qits.example.test/certificates/api/public-certificate";

  @Test
  void theDefaultIsTheServiceHostNameUnderTheDomain() {
    assertEquals(DEFAULT, PublicCertificateHolder.defaultUrl("example.test"));
    assertEquals(DEFAULT, PublicCertificateHolder.defaultUrl(" example.test. "));
    assertEquals(
        Optional.of(DEFAULT),
        holder(Map.of("QITS_DOMAIN", "example.test", "QITS_ENVIRONMENT", "prod"), Optional.empty())
            .url());
  }

  @Test
  void aConfiguredUrlWins() {
    assertEquals(
        Optional.of("https://127.0.0.1:9/x"),
        holder(Map.of("QITS_DOMAIN", "example.test"), Optional.of(" https://127.0.0.1:9/x ")).url());
  }

  @Test
  void withoutDomainAndUrlThereIsNone() {
    assertEquals(Optional.empty(), holder(Map.of(), Optional.empty()).url());
    assertEquals(Optional.empty(), holder(Map.of(), Optional.of(" ")).url());
  }

  private static PublicCertificateHolder holder(Map<String, String> env, Optional<String> url) {
    PublicCertificateHolder holder = new PublicCertificateHolder();
    holder.config =
        new SmallRyeConfigBuilder()
            .withSources(new PropertiesConfigSource(new HashMap<>(env), "test", 500))
            .build();
    holder.settings =
        new ClientConfig() {
          public Optional<Boolean> enabled() {
            return Optional.of(false);
          }

          public Optional<String> url() {
            return url;
          }

          public Duration poll() {
            return Duration.ZERO;
          }

          public Duration timeout() {
            return Duration.ofSeconds(1);
          }

          public boolean anyDeployerPair() {
            return false;
          }
        };
    return holder;
  }
}
