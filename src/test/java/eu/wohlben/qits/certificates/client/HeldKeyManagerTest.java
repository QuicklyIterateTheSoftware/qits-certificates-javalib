package eu.wohlben.qits.certificates.client;

import static eu.wohlben.qits.certificates.client.TestPki.DOMAIN;
import static eu.wohlben.qits.certificates.client.TestPki.PUBLIC_INTERMEDIATE;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import eu.wohlben.qits.certificates.client.TestPki.Issued;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;

/**
 * The key manager the TLS engine asks per handshake: a swap is seen by the next handshake, and a
 * handshake that chose its alias before the swap still gets a matching chain and key. Plain JDK
 * types only, made at run time, so a native image runs the same code.
 */
class HeldKeyManagerTest {

  private static HeldCertificate held(Issued issued) throws Exception {
    CertificatesAccess access = TestPki.access();
    return HeldCertificate.check(
        issued.chainPem(), issued.keyPem(), null, false, HeldCertificate.Origin.FILES,
        access.publicRoots(), access.platformAnchors(), DOMAIN, Set.of(), Instant.now());
  }

  @Test
  void theNextHandshakeGetsTheSwappedCertificateAndAnEarlierAliasKeepsItsPair() throws Exception {
    HeldCertificate first = held(PUBLIC_INTERMEDIATE.leaf(0x51, Duration.ofDays(60)));
    HeldCertificate second = held(PUBLIC_INTERMEDIATE.leaf(0x52, Duration.ofDays(90)));
    AtomicReference<HeldCertificate> current = new AtomicReference<>(first);
    HeldKeyManager manager = new HeldKeyManager(current::get);
    String keyType = first.key().getAlgorithm();

    String before = manager.chooseEngineServerAlias(keyType, null, null);
    assertEquals(HeldKeyManager.ALIAS_PREFIX + "51", before);

    current.set(second);
    String after = manager.chooseEngineServerAlias(keyType, null, null);
    assertEquals(HeldKeyManager.ALIAS_PREFIX + "52", after);
    assertEquals(second.leaf(), manager.getCertificateChain(after)[0]);
    assertEquals(second.key(), manager.getPrivateKey(after));

    // Chosen before the swap: still the first certificate's chain and key, never a mix.
    assertArrayEquals(first.chain().toArray(X509Certificate[]::new), manager.getCertificateChain(before));
    assertEquals(first.key(), manager.getPrivateKey(before));
  }

  @Test
  void aKeyTypeTheKeyDoesNotFitGetsNoAliasAndAClientGetsNothing() throws Exception {
    HeldCertificate held = held(PUBLIC_INTERMEDIATE.leaf(0x53, Duration.ofDays(60)));
    HeldKeyManager manager = new HeldKeyManager(() -> held);
    String other = "EC".equals(held.key().getAlgorithm()) ? "RSA" : "EC";
    assertNull(manager.chooseEngineServerAlias(other, null, null));
    assertNull(manager.getServerAliases(other, null));
    assertNull(manager.getCertificateChain("qits-public#unknown"));
    assertNull(manager.getPrivateKey(null));
    assertNull(manager.chooseEngineClientAlias(new String[] {"EC"}, null, null));
    assertNull(manager.getClientAliases("EC", null));
  }

  @Test
  void theSnapshotKeyStoreHoldsTheHeldPair() throws Exception {
    HeldCertificate held = held(PUBLIC_INTERMEDIATE.leaf(0x54, Duration.ofDays(60)));
    var store = WildcardKeyStore.snapshot(held);
    assertEquals(held.leaf(), store.getCertificate(HeldKeyManager.ALIAS_PREFIX + "54"));
  }
}
