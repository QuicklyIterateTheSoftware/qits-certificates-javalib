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
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.List;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import org.junit.jupiter.api.Test;

/**
 * The boot order when the deployer's files are unusable and qits-certificates holds nothing yet:
 * the listener binds with the placeholder and readiness is DOWN; the temporary certificate is taken
 * as soon as it is served; the public one replaces it at once. No restart in between.
 */
@QuarkusTest
@QuarkusTestResource(value = ColdBootResource.class, restrictToAnnotatedClass = true)
class ColdBootTest {

  @Inject PublicCertificateHolder holder;

  @TestHTTPResource(value = "/", tls = true)
  URL tls;

  @TestHTTPResource("/")
  URL plain;

  private X509Certificate served() throws Exception {
    SSLContext context = SSLContext.getInstance("TLS");
    context.init(null, new TrustManager[] {new X509TrustManager() {
      public void checkClientTrusted(X509Certificate[] chain, String authType) {}
      public void checkServerTrusted(X509Certificate[] chain, String authType) {}
      public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
    }}, null);
    try (SSLSocket socket = (SSLSocket) context.getSocketFactory().createSocket(tls.getHost(), tls.getPort())) {
      socket.startHandshake();
      return (X509Certificate) socket.getSession().getPeerCertificates()[0];
    }
  }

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

  /**
   * The serial now, or null for a handshake dropped while the server swaps its TLS options (a
   * Vert.x race on a connection accepted during the swap; a client retries).
   */
  private String servedOrNull() throws Exception {
    try {
      return served().getSerialNumber().toString(16);
    } catch (javax.net.ssl.SSLException dropped) {
      return null;
    }
  }

  private void awaitServed(String serial) throws Exception {
    long deadline = System.currentTimeMillis() + 20_000;
    while (!serial.equals(servedOrNull()) && System.currentTimeMillis() < deadline) {
      Thread.sleep(100);
    }
    assertEquals(serial, served().getSerialNumber().toString(16));
  }

  @Test
  void placeholderThenTemporaryThenPublic_withoutARestart() throws Exception {
    X509Certificate first = served();
    assertTrue(first.getSubjectX500Principal().getName().contains(Placeholder.SUBJECT), first.getSubjectX500Principal().getName());
    assertEquals(List.of(List.of(2, "svc.qits.example.test")), List.copyOf(first.getSubjectAlternativeNames()));
    assertEquals("DOWN", readiness());

    Issued temporary = TestPki.PLATFORM_CA.leaf(0x2001, Duration.ofDays(60));
    ColdBootResource.certificates.serve(temporary, true);
    awaitServed(temporary.serial());
    assertEquals(CertificateKind.TEMPORARY, holder.held().kind());
    assertEquals("UP", readiness());

    // A public certificate replaces the temporary one at once, though it ends earlier.
    Issued letsEncrypt = TestPki.PUBLIC_INTERMEDIATE.leaf(0x2002, Duration.ofDays(30));
    ColdBootResource.certificates.serve(letsEncrypt, false);
    holder.refresh();
    awaitServed(letsEncrypt.serial());
    assertEquals(CertificateKind.PUBLIC, holder.held().kind());
  }
}
