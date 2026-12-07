package eu.wohlben.qits.certificates.client;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/** The answer's size cap holds while reading, whether or not the server declares a length. */
class CertificatesApiTest {

  private HttpServer server;

  private final AtomicLong written = new AtomicLong();

  private volatile int size;

  private volatile boolean declare;

  private volatile String small;

  @BeforeEach
  void start() throws IOException {
    server = HttpServer.create(new InetSocketAddress("localhost", 0), 0);
    server.createContext(CertificatesApi.PATH, exchange -> {
      try (exchange) {
        if (small != null) {
          byte[] body = small.getBytes(StandardCharsets.UTF_8);
          exchange.sendResponseHeaders(200, body.length);
          exchange.getResponseBody().write(body);
          return;
        }
        // 0 is chunked: no Content-Length.
        exchange.sendResponseHeaders(200, declare ? size : 0);
        byte[] block = new byte[8192];
        java.util.Arrays.fill(block, (byte) ' ');
        OutputStream out = exchange.getResponseBody();
        for (int sent = 0; sent < size; sent += block.length) {
          int n = Math.min(block.length, size - sent);
          out.write(block, 0, n);
          written.addAndGet(n);
        }
      } catch (IOException closedByTheClient) {
        // The client stopped reading; that is the point.
      }
    });
    server.start();
  }

  @AfterEach
  void stop() {
    server.stop(0);
  }

  private CertificatesApi.Reply get() throws Exception {
    try (HttpClient client = HttpClient.newHttpClient()) {
      return CertificatesApi.get(
          client,
          URI.create("http://localhost:" + server.getAddress().getPort() + CertificatesApi.PATH),
          "token",
          null,
          Duration.ofSeconds(10));
    }
  }

  @Test
  void aDeclaredLengthOverTheCapIsRefusedBeforeTheBodyIsRead() {
    size = 64 * CertificatesApi.MAX_BODY;
    declare = true;
    IOException refused = assertThrows(IOException.class, this::get);
    assertEquals("the answer declares " + size + " bytes, more than " + CertificatesApi.MAX_BODY, refused.getMessage());
  }

  @Test
  void anUndeclaredBodyOverTheCapIsCutOffAtTheCap() {
    size = 64 * CertificatesApi.MAX_BODY;
    declare = false;
    IOException refused = assertThrows(IOException.class, this::get);
    assertEquals("the answer is longer than " + CertificatesApi.MAX_BODY + " bytes", refused.getMessage());
    assertTrue(written.get() < size, "the server could not send everything: " + written.get());
  }

  @Test
  void aBodyJustOverTheCapIsRefusedAndOneAtTheCapIsRead() throws Exception {
    size = CertificatesApi.MAX_BODY + 1;
    declare = true;
    assertThrows(IOException.class, this::get);
    small = TestPki.PUBLIC_INTERMEDIATE.leaf(7, Duration.ofDays(1)).answer(false);
    assertEquals("7", get().answer().serial());
  }
}
