package eu.wohlben.qits.certificates.client;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.quarkus.runtime.configuration.DurationConverter;
import io.smallrye.config.EnvConfigSource;
import io.smallrye.config.PropertiesConfigSource;
import io.smallrye.config.SmallRyeConfig;
import io.smallrye.config.SmallRyeConfigBuilder;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

/**
 * {@link ClientConfig} resolved the way the JVM build and the native image resolve it. No Quarkus
 * application is built: the configuration is made from the same sources.
 *
 * <ul>
 *   <li>Mapping defaults ({@code @WithDefault}) at {@code Integer.MIN_VALUE}.
 *   <li>The service's {@code application.properties}: at 250 on the JVM; in a native image
 *       recorded at build time into "Runtime Values" at ordinal 0.
 *   <li>The environment at 300.
 * </ul>
 *
 * <p>This library adds no config source: so no ordinal of its own can ever beat the service.
 */
class NativeResolutionTest {

  private enum Build {
    JVM(250, "PropertiesConfigSource[source=application.properties]"),
    NATIVE(0, "Runtime Values");

    final int ordinal;
    final String name;

    Build(int ordinal, String name) {
      this.ordinal = ordinal;
      this.name = name;
    }
  }

  /** Each key, the library's default, and a value a service would set instead. */
  private static final Map<String, String> SERVICE =
      Map.of(
          "qits.certificates.client.enabled", "true",
          "qits.certificates.client.url", "https://certificates.internal:9443/certificates/api/public-certificate",
          "qits.certificates.client.poll", "2m",
          "qits.certificates.client.timeout", "3s");

  private static ClientConfig resolve(Build build, Map<String, String> file, Map<String, String> env) {
    SmallRyeConfig config =
        new SmallRyeConfigBuilder()
            .addDefaultInterceptors()
            // Quarkus' own reading of "10m" and "3s", registered in every Quarkus build.
            .withConverter(Duration.class, 200, new DurationConverter())
            .withMapping(ClientConfig.class)
            .withSources(new PropertiesConfigSource(file, build.name, build.ordinal))
            .withSources(new EnvConfigSource(env, 300))
            .build();
    return config.getConfigMapping(ClientConfig.class);
  }

  @ParameterizedTest
  @EnumSource(Build.class)
  void everyKeyTheServiceSetsWins(Build build) {
    ClientConfig config = resolve(build, SERVICE, Map.of());
    assertEquals(Optional.of(true), config.enabled());
    assertEquals(SERVICE.get("qits.certificates.client.url"), config.url());
    assertEquals(Duration.ofMinutes(2), config.poll());
    assertEquals(Duration.ofSeconds(3), config.timeout());
  }

  @ParameterizedTest
  @EnumSource(Build.class)
  void withoutTheServiceTheDefaultsApply(Build build) {
    ClientConfig config = resolve(build, Map.of(), Map.of());
    assertEquals(Optional.empty(), config.enabled());
    assertEquals("https://dev-qits-certificates:8443/certificates/api/public-certificate", config.url());
    assertEquals(Duration.ofMinutes(10), config.poll());
    assertEquals(Duration.ofSeconds(10), config.timeout());
  }

  @ParameterizedTest
  @EnumSource(Build.class)
  void theUrlFollowsTheEnvironmentAndAnEnvironmentVariableBeatsTheFile(Build build) {
    assertEquals(
        "https://prod-qits-certificates:8443/certificates/api/public-certificate",
        resolve(build, Map.of(), Map.of("QITS_ENVIRONMENT", "prod")).url());
    assertEquals(
        Optional.of(false),
        resolve(build, SERVICE, Map.of("QITS_CERTIFICATES_CLIENT_ENABLED", "false")).enabled());
  }

  @Test
  void theLibraryShipsNoConfigSourceThatCouldOutrankTheService() throws Exception {
    Path classes = Path.of("target/classes/META-INF");
    assertFalse(
        Files.exists(classes.resolve("microprofile-config.properties")),
        "a microprofile-config.properties is read at 100, above a native image's Runtime Values (0)");
    Path services = classes.resolve("services");
    if (Files.isDirectory(services)) {
      try (Stream<Path> files = Files.list(services)) {
        assertTrue(
            files.map(Path::getFileName).map(Path::toString).noneMatch(name -> name.contains("config")),
            "no ConfigSource or ConfigSourceFactory is registered");
      }
    }
  }
}
