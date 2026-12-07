package eu.wohlben.qits.certificates.client;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import eu.wohlben.qits.certificates.client.TestPki.Issued;
import io.quarkus.test.common.QuarkusTestResource;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import jakarta.inject.Inject;
import java.math.BigInteger;
import java.net.URI;
import java.net.URL;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.function.Supplier;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestMethodOrder;

/**
 * A Quarkus service with qits-ingress-core and this library, handed the certificate by the
 * deployer ({@link DeployerResource}). The holder replaces qits-ingress-core's file source; each
 * new certificate it takes is served on the next handshake, with no restart. The steps build on
 * each other, so they run in order.
 */
@QuarkusTest
@QuarkusTestResource(value = DeployerResource.class, restrictToAnnotatedClass = true)
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
class InMemoryReloadTest {

  private static final String HOST = "svc.qits.example.test";

  private static final List<String> WIDER =
      List.of(TestPki.DOMAIN, "*." + TestPki.DOMAIN, "*.qits." + TestPki.DOMAIN, "*.dev.acme." + TestPki.DOMAIN);

  @Inject PublicCertificateHolder holder;

  @Inject eu.wohlben.qits.ingress.tls.CertificateSource source;

  @TestHTTPResource(value = "/", tls = true)
  URL tls;

  @TestHTTPResource("/")
  URL plain;

  static Issued second;

  /** The serial a fresh TLS handshake on the service's TLS port presents. */
  private BigInteger served() throws Exception {
    SSLContext context = SSLContext.getInstance("TLS");
    context.init(null, new TrustManager[] {new TrustAll()}, null);
    try (SSLSocket socket = (SSLSocket) context.getSocketFactory().createSocket(tls.getHost(), tls.getPort())) {
      SSLParameters parameters = socket.getSSLParameters();
      parameters.setServerNames(List.of(new SNIHostName(HOST)));
      socket.setSSLParameters(parameters);
      socket.startHandshake();
      return ((X509Certificate) socket.getSession().getPeerCertificates()[0]).getSerialNumber();
    }
  }

  /** The serial now, or null for a handshake dropped while the server swaps (a client retries). */
  private BigInteger servedOrNull() throws Exception {
    try {
      return served();
    } catch (javax.net.ssl.SSLException dropped) {
      return null;
    }
  }

  private void awaitServed(BigInteger serial) throws Exception {
    long deadline = System.currentTimeMillis() + 15_000;
    BigInteger now = servedOrNull();
    while (!serial.equals(now) && System.currentTimeMillis() < deadline) {
      Thread.sleep(100);
      now = servedOrNull();
    }
    now = served();
    assertEquals(serial.toString(16), now.toString(16));
  }

  private static void await(Supplier<Boolean> condition, String what) throws InterruptedException {
    long deadline = System.currentTimeMillis() + 10_000;
    while (!condition.get() && System.currentTimeMillis() < deadline) {
      Thread.sleep(50);
    }
    assertTrue(condition.get(), what);
  }

  private static String issued(Issued issued, boolean temporary) {
    return new JsonObject()
        .put("kind", "public")
        .put("serial", issued.serial())
        .put("names", new JsonArray(Pem.dnsNames(issued.leaf()).stream().toList()))
        .put("notAfter", issued.notAfter().toString())
        .put("staging", false)
        .put("temporary", temporary)
        .encode();
  }

  @Test
  @Order(1)
  void theHolderIsTheSourceAndServesTheDeployersCertificateFirst() throws Exception {
    assertTrue(source instanceof PublicCertificateHolder, source.getClass().getName());
    assertEquals(DeployerResource.deployed.leaf().getSerialNumber(), served());
    assertEquals(CertificateKind.PUBLIC, holder.held().kind());
    FakeCertificates api = DeployerResource.certificates;
    await(() -> !api.ifNoneMatch.isEmpty(), "the holder asked qits-certificates");
    assertEquals("Bearer held-token", api.authorizations.getFirst());
    assertEquals("\"" + DeployerResource.deployed.serial() + "\"", api.ifNoneMatch.getFirst());
  }

  @Test
  @Order(2)
  void theReadinessCheckIsUpWithAPublicCertificate() throws Exception {
    try (HttpClient client = HttpClient.newHttpClient()) {
      HttpResponse<String> ready =
          client.send(
              HttpRequest.newBuilder(URI.create(plain.toString() + "q/health/ready")).build(),
              HttpResponse.BodyHandlers.ofString());
      assertEquals(200, ready.statusCode(), ready.body());
      JsonObject check =
          new JsonObject(ready.body()).getJsonArray("checks").stream()
              .map(JsonObject.class::cast)
              .filter(c -> PublicCertificateCheck.NAME.equals(c.getString("name")))
              .findFirst()
              .orElseThrow();
      assertEquals("UP", check.getString("status"));
      assertEquals("PUBLIC", check.getJsonObject("data").getString("kind"));
    }
  }

  @Test
  @Order(3)
  void aNewCertificateThatAddsNoServedNameIsIgnored() throws Exception {
    second = TestPki.PUBLIC_INTERMEDIATE.leaf(0x1002, Duration.ofDays(90));
    DeployerResource.certificates.serve(second, false);
    assertFalse(holder.handleEvent(PublicCertificateHolder.EVENT_ISSUED, issued(second, false)));
    assertEquals(DeployerResource.deployed.leaf().getSerialNumber(), served());
  }

  @Test
  @Order(4)
  void anExpiringEventReloadsTheNewOneInMemory() throws Exception {
    String expiring =
        new JsonObject()
            .put("kind", "public")
            .put("holder", "application:svc")
            .put("serial", DeployerResource.deployed.serial())
            .put("notAfter", Instant.now().toString())
            .put("currentSerial", second.serial())
            .encode();
    assertTrue(holder.handleEvent(PublicCertificateHolder.EVENT_EXPIRING, expiring));
    awaitServed(second.leaf().getSerialNumber());
    assertEquals(second.serial(), holder.held().serial());
  }

  @Test
  @Order(5)
  void aTemporaryCertificateNeverReplacesThePublicOne() throws Exception {
    Issued temporary = TestPki.PLATFORM_CA.leaf(0x1003, Duration.ofDays(120));
    DeployerResource.certificates.serve(temporary, true);
    assertFalse(holder.handleEvent(PublicCertificateHolder.EVENT_ISSUED, issued(temporary, true)));
    int asked = DeployerResource.certificates.ifNoneMatch.size();
    holder.refresh();
    await(() -> DeployerResource.certificates.ifNoneMatch.size() > asked, "a fetch after the refresh");
    await(() -> holder.keeperForTest().last() == Keeper.Outcome.REFUSED, "the temporary one is refused");
    assertEquals(second.leaf().getSerialNumber(), served());
  }

  @Test
  @Order(6)
  void anIssuedEventThatAddsAServedNameReloadsInMemory() throws Exception {
    Issued wider = TestPki.PUBLIC_INTERMEDIATE.leaf(0x1004, Duration.ofDays(120), WIDER);
    DeployerResource.certificates.serve(wider, false);
    assertTrue(holder.handleEvent(PublicCertificateHolder.EVENT_ISSUED, issued(wider, false)));
    awaitServed(wider.leaf().getSerialNumber());
  }

  /** The handshake is all this suite reads; trust is the holder's business. */
  private static final class TrustAll implements X509TrustManager {
    @Override
    public void checkClientTrusted(X509Certificate[] chain, String authType) {}

    @Override
    public void checkServerTrusted(X509Certificate[] chain, String authType) {}

    @Override
    public X509Certificate[] getAcceptedIssuers() {
      return new X509Certificate[0];
    }
  }
}
