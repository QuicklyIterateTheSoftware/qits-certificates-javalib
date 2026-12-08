package eu.wohlben.qits.certificates.client;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import eu.wohlben.qits.certificates.client.TestPki.Issued;
import io.quarkus.test.common.QuarkusTestResource;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.vertx.core.json.JsonObject;
import jakarta.inject.Inject;
import java.net.URI;
import java.net.URL;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Set;
import org.junit.jupiter.api.Test;

/**
 * The one boot that starts with the placeholder: no certificate files are named, the service
 * turned the holder on itself, and qits-certificates holds nothing yet. Readiness is DOWN; the
 * temporary certificate is taken as soon as it is served; the public one replaces it at once. No
 * restart in between.
 */
@QuarkusTest
@QuarkusTestResource(value = ColdBootResource.class, restrictToAnnotatedClass = true)
class ColdBootTest {

  @Inject PublicCertificateHolder holder;

  @TestHTTPResource("/")
  URL plain;

  private String readiness() throws Exception {
    try (HttpClient client = HttpClient.newHttpClient()) {
      HttpResponse<String> ready =
          client.send(HttpRequest.newBuilder(URI.create(plain + "q/health/ready")).build(), HttpResponse.BodyHandlers.ofString());
      return new JsonObject(ready.body()).getJsonArray("checks").stream()
          .map(JsonObject.class::cast)
          .filter(c -> PublicCertificateCheck.NAME.equals(c.getString("name")))
          .findFirst()
          .orElseThrow()
          .getString("status");
    }
  }

  private void awaitHeld(String serial) throws Exception {
    long deadline = System.currentTimeMillis() + 20_000;
    while (!serial.equals(holder.held().serial()) && System.currentTimeMillis() < deadline) {
      Thread.sleep(100);
    }
    assertEquals(serial, holder.held().serial());
  }

  @Test
  void placeholderThenTemporaryThenPublic_withoutARestart() throws Exception {
    HeldCertificate first = holder.held();
    assertEquals(CertificateKind.PLACEHOLDER, first.kind());
    assertTrue(first.leaf().getSubjectX500Principal().getName().contains(Placeholder.SUBJECT));
    assertEquals(Set.of("svc.qits.example.test"), first.names());
    assertEquals("DOWN", readiness());

    Issued temporary = TestPki.PLATFORM_CA.leaf(0x2001, Duration.ofDays(60));
    ColdBootResource.certificates.serve(temporary, true);
    awaitHeld(temporary.serial());
    assertEquals(CertificateKind.TEMPORARY, holder.held().kind());
    assertEquals("UP", readiness());

    // A public certificate replaces the temporary one at once, though it ends earlier.
    Issued letsEncrypt = TestPki.PUBLIC_INTERMEDIATE.leaf(0x2002, Duration.ofDays(30));
    ColdBootResource.certificates.serve(letsEncrypt, false);
    holder.refresh();
    awaitHeld(letsEncrypt.serial());
    assertEquals(CertificateKind.PUBLIC, holder.held().kind());
  }
}
