package eu.wohlben.qits.certificates.client;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;
import eu.wohlben.qits.certificates.client.TestPki.Issued;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;

/**
 * qits-certificates' A1 on a TLS listener whose certificate the test platform CA signed for {@code
 * localhost}, as the real TLS port's platform-CA certificate chains to the platform anchors.
 */
final class FakeCertificates implements AutoCloseable {

  private final HttpsServer server;

  volatile Issued serving;

  volatile boolean temporary;

  final List<String> authorizations = new CopyOnWriteArrayList<>();

  final List<String> ifNoneMatch = new CopyOnWriteArrayList<>();

  FakeCertificates() throws Exception {
    Issued own = TestPki.PLATFORM_CA.leaf(0x8443, Duration.ofDays(1), List.of("localhost"));
    KeyStore store = KeyStore.getInstance("PKCS12");
    store.load(null, null);
    store.setKeyEntry("server", own.keys().getPrivate(), new char[0], own.chain().toArray(new java.security.cert.Certificate[0]));
    KeyManagerFactory keys = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
    keys.init(store, new char[0]);
    SSLContext context = SSLContext.getInstance("TLS");
    context.init(keys.getKeyManagers(), null, null);
    server = HttpsServer.create(new InetSocketAddress("localhost", 0), 0);
    server.setHttpsConfigurator(new HttpsConfigurator(context));
    server.createContext(CertificatesApi.PATH, this::answer);
    server.start();
  }

  String url() {
    return "https://localhost:" + server.getAddress().getPort() + CertificatesApi.PATH;
  }

  void serve(Issued issued, boolean temporary) {
    this.temporary = temporary;
    this.serving = issued;
  }

  private void answer(HttpExchange exchange) throws IOException {
    authorizations.add(String.valueOf(exchange.getRequestHeaders().getFirst("Authorization")));
    String tags = exchange.getRequestHeaders().getFirst("If-None-Match");
    ifNoneMatch.add(String.valueOf(tags));
    Issued current = serving;
    exchange.getResponseHeaders().add("Cache-Control", "no-store");
    if (current == null) {
      exchange.sendResponseHeaders(503, -1);
    } else if (tags != null && tags.contains("\"" + current.serial() + "\"")) {
      exchange.getResponseHeaders().add("ETag", "\"" + current.serial() + "\"");
      exchange.sendResponseHeaders(304, -1);
    } else {
      byte[] body = current.answer(temporary).getBytes(StandardCharsets.UTF_8);
      exchange.getResponseHeaders().add("Content-Type", "application/json");
      exchange.getResponseHeaders().add("ETag", "\"" + current.serial() + "\"");
      exchange.sendResponseHeaders(200, body.length);
      exchange.getResponseBody().write(body);
    }
    exchange.close();
  }

  @Override
  public void close() {
    server.stop(0);
  }
}
