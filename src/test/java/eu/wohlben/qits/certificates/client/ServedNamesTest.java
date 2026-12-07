package eu.wohlben.qits.certificates.client;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;

class ServedNamesTest {

  private static final List<String> NAMES = List.of("example.test", "*.example.test", "*.qits.example.test");

  @Test
  void aWildcardCoversExactlyOneLabel() {
    assertTrue(ServedNames.covers(NAMES, "svc.qits.example.test"));
    assertTrue(ServedNames.covers(NAMES, "qits.example.test"));
    assertTrue(ServedNames.covers(NAMES, "example.test"));
    assertFalse(ServedNames.covers(NAMES, "a.b.qits.example.test"));
    assertFalse(ServedNames.covers(NAMES, "svc.dev.acme.example.test"));
    assertFalse(ServedNames.covers(NAMES, "example.org"));
    assertFalse(ServedNames.covers(List.of("*.example.test"), "example.test"));
  }

  @Test
  void caseAndATrailingDotDoNotMatter() {
    assertTrue(ServedNames.covers(List.of("*.QITS.example.test"), "Svc.qits.Example.Test."));
  }

  @Test
  void theDeployersListIsTrimmedAndLowerCased() {
    assertEquals(Set.of("a.example.test", "b.example.test"), ServedNames.parse(" A.example.test., ,b.example.test,"));
    assertEquals(Set.of(), ServedNames.parse(null));
  }

  @Test
  void aCertificateAddsAServedNameOnlyWhenTheHeldOneLacksIt() {
    Set<String> served = Set.of("svc.qits.example.test", "svc.dev.acme.example.test");
    List<String> wider = List.of("*.qits.example.test", "*.dev.acme.example.test");
    assertTrue(ServedNames.addsServedName(served, NAMES, wider));
    assertFalse(ServedNames.addsServedName(served, wider, NAMES));
    assertFalse(ServedNames.addsServedName(Set.of("svc.qits.example.test"), NAMES, wider));
    assertTrue(ServedNames.addsServedName(Set.of(), NAMES, NAMES));
  }
}
