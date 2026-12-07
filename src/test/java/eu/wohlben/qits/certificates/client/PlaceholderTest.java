package eu.wohlben.qits.certificates.client;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.vertx.core.Vertx;
import io.vertx.core.buffer.Buffer;
import io.vertx.core.net.PemKeyCertOptions;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;

/** The placeholder is a real certificate, made without Bouncy Castle, that Vert.x loads. */
class PlaceholderTest {

  @Test
  void itIsSelfSignedForTheServedNamesAndValidForADay() throws Exception {
    Instant now = Instant.now();
    HeldCertificate placeholder = Placeholder.create(Set.of("svc.qits.example.test"), now);
    X509Certificate leaf = placeholder.leaf();
    leaf.verify(leaf.getPublicKey());
    assertEquals(CertificateKind.PLACEHOLDER, placeholder.kind());
    assertEquals(Set.of("svc.qits.example.test"), placeholder.names());
    assertEquals(List.of("1.3.6.1.5.5.7.3.1"), leaf.getExtendedKeyUsage());
    assertTrue(leaf.getSubjectX500Principal().getName().contains(Placeholder.SUBJECT));
    assertTrue(placeholder.live(now));
    assertFalse(placeholder.usable(now));
    assertEquals(Duration.ofDays(1).plusMinutes(1), Duration.between(placeholder.notBefore(), placeholder.notAfter()));
    assertTrue(Pem.matches(placeholder.key(), leaf));
  }

  @Test
  void withoutServedNamesItNamesAnInvalidHost() {
    assertEquals(Set.of(Placeholder.NAME), Placeholder.create(Set.of(), Instant.now()).names());
  }

  @Test
  void vertxLoadsItAsTheListenerWould() throws Exception {
    HeldCertificate placeholder = Placeholder.create(Set.of(), Instant.now());
    Vertx vertx = Vertx.vertx();
    try {
      KeyStore store =
          new PemKeyCertOptions()
              .addCertValue(Buffer.buffer(placeholder.chainPem()))
              .addKeyValue(Buffer.buffer(placeholder.keyPem()))
              .loadKeyStore(vertx);
      assertTrue(store.isKeyEntry(store.aliases().nextElement()));
    } finally {
      vertx.close().toCompletionStage().toCompletableFuture().join();
    }
  }
}
