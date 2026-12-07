package eu.wohlben.qits.certificates.client;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import eu.wohlben.qits.certificates.client.HeldCertificate.Refused;
import java.time.Duration;
import java.time.Instant;
import java.util.Set;
import org.junit.jupiter.api.Test;

/** Crafted DER: lengths that overflow, deep nesting, oversized input. Each is a plain refusal. */
class DerTest {

  @Test
  void aLengthNearIntegerMaxIsRefused_notOverflowedPastTheBoundsCheck() {
    // at = 6 after the header; 6 + 0x7fffffff overflows an int.
    byte[] crafted = {0x30, (byte) 0x84, 0x7f, (byte) 0xff, (byte) 0xff, (byte) 0xff, 0x00};
    assertEquals("truncated DER", assertThrows(IllegalArgumentException.class, () -> Der.read(crafted)).getMessage());
    byte[] almost = {0x30, (byte) 0x84, 0x7f, (byte) 0xff, (byte) 0xff, (byte) 0xfa, 0x00};
    assertThrows(IllegalArgumentException.class, () -> Der.read(almost));
  }

  @Test
  void aLengthWithTheHighBitSetIsRefused() {
    byte[] negative = {0x30, (byte) 0x84, (byte) 0x80, 0x00, 0x00, 0x00, 0x00};
    assertThrows(IllegalArgumentException.class, () -> Der.read(negative));
  }

  @Test
  void aShortFormLengthPastTheEndAndALengthCountPastTheEndAreRefused() {
    assertThrows(IllegalArgumentException.class, () -> Der.read(new byte[] {0x30, 0x7f, 0x00}));
    assertThrows(IllegalArgumentException.class, () -> Der.read(new byte[] {0x30, (byte) 0x84, 0x00}));
    assertThrows(IllegalArgumentException.class, () -> Der.read(new byte[] {0x30}));
  }

  @Test
  void anOversizedInputIsRefusedBeforeItIsRead() {
    byte[] big = new byte[Der.MAX_INPUT + 1];
    assertThrows(IllegalArgumentException.class, () -> Der.read(big));
  }

  @Test
  void wellFormedDerStillReads() {
    byte[] der = Der.sequence(Der.integer(java.math.BigInteger.TEN), Der.octets(new byte[300]));
    var outer = Der.read(der);
    assertEquals(1, outer.size());
    assertEquals(2, Der.read(outer.getFirst().content()).size());
  }

  /** {@code depth} SEQUENCEs inside each other around an empty one. */
  static byte[] nested(int depth) {
    byte[] der = Der.sequence();
    for (int i = 0; i < depth; i++) {
      der = Der.sequence(der);
    }
    return der;
  }

  @Test
  void aDeeplyNestedSec1KeyIsAPlainRefusal() {
    String pem = Pem.block("EC PRIVATE KEY", nested(50_000));
    IllegalArgumentException refused = assertThrows(IllegalArgumentException.class, () -> Pem.key(pem));
    assertEquals("the key is longer than " + 2 * Der.MAX_INPUT + " characters", refused.getMessage());
    String shallower = Pem.block("EC PRIVATE KEY", nested(2_000));
    assertEquals("the key is not a usable EC PRIVATE KEY",
        assertThrows(IllegalArgumentException.class, () -> Pem.key(shallower)).getMessage());
  }

  @Test
  void aDeeplyNestedCertificateIsARefusal_notAnError() {
    String chain = Pem.block("CERTIFICATE", nested(50_000));
    TestPki.Issued key = TestPki.PUBLIC_INTERMEDIATE.leaf(1, Duration.ofDays(1));
    assertThrows(Refused.class, () -> HeldCertificate.check(
        chain, key.keyPem(), null, false, HeldCertificate.Origin.ANSWER,
        TestPki.PUBLIC_ROOT.anchors(), TestPki.PLATFORM_CA.anchors(), TestPki.DOMAIN, Set.of(), Instant.now()));
  }

}
