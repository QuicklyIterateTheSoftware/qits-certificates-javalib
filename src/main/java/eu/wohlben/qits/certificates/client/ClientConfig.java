package eu.wohlben.qits.certificates.client;

import io.smallrye.config.ConfigMapping;
import io.smallrye.config.WithDefault;
import java.time.Duration;
import java.util.Optional;

/**
 * {@code qits.certificates.client.*}. Every default here is a mapping default, which SmallRye
 * keeps at ordinal {@code Integer.MIN_VALUE}: below the service's {@code application.properties}
 * in both builds (250 on the JVM, 0 as "Runtime Values" in a native image). This library ships no
 * config source of its own, so a key the service sets always wins (NativeResolutionTest).
 */
@ConfigMapping(prefix = "qits.certificates.client")
public interface ClientConfig {

  /**
   * Whether the holder fetches from qits-certificates. Unset: it starts when a TLS listener
   * follows it (qits-ingress-core does that when the deployer handed the service the certificate).
   * {@code true}: at startup, for a service that uses the holder without qits-ingress-core.
   * {@code false}: never; the deployer's files are served as they are.
   */
  Optional<Boolean> enabled();

  /**
   * API A1. Must be https. Unset: qits-certificates by its host name on its one TLS port,
   * {@code https://certificates.qits.${QITS_DOMAIN}/certificates/api/public-certificate}
   * (qits-3607; {@link PublicCertificateHolder#defaultUrl}). Not a mapping default, because a
   * service without {@code QITS_DOMAIN} must still start: it then fetches nothing.
   */
  Optional<String> url();

  /** How often A1 is asked again (with {@code If-None-Match}) once it answered. 0 turns it off. */
  @WithDefault("10m")
  Duration poll();

  /** One request's timeout. */
  @WithDefault("10s")
  Duration timeout();

  /**
   * {@code true} for a service every other start depends on (qits-idp): the deployer's pair is
   * served whenever its key belongs to its certificate, even expired, for other names or
   * untrusted, and the readiness check {@code public-certificate} stays UP. The wellness check
   * {@code public-certificate-held} and a WARN at start say what is held. Default {@code false}:
   * such a pair stops the start, and readiness is DOWN while the held certificate is not usable.
   */
  @WithDefault("false")
  boolean anyDeployerPair();
}
