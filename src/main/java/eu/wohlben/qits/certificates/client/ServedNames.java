package eu.wohlben.qits.certificates.client;

import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Set;

/** The names a service serves, and whether a certificate covers one. */
public final class ServedNames {

  private ServedNames() {}

  /** The full host names the service serves, comma-separated; set by the deployer. */
  public static final String ENV = "QITS_SERVED_HOSTS";

  /** {@value #ENV}'s value as a set: trimmed, lower case, no trailing dot, no blanks. */
  public static Set<String> parse(String commaSeparated) {
    Set<String> names = new LinkedHashSet<>();
    if (commaSeparated != null) {
      for (String part : commaSeparated.split(",")) {
        String name = normal(part);
        if (!name.isEmpty()) {
          names.add(name);
        }
      }
    }
    return Set.copyOf(names);
  }

  /**
   * Whether a certificate with these DNS names covers {@code host}: an exact name, or {@code
   * *.<rest>} for exactly one label in front of {@code rest}.
   */
  public static boolean covers(Collection<String> names, String host) {
    String wanted = normal(host);
    int dot = wanted.indexOf('.');
    for (String raw : names) {
      String name = normal(raw);
      if (name.equals(wanted)) {
        return true;
      }
      if (name.startsWith("*.") && dot > 0 && wanted.substring(dot + 1).equals(name.substring(2))) {
        return true;
      }
    }
    return false;
  }

  /**
   * Whether {@code candidate} covers a served name that {@code held} does not. With no served
   * names, every certificate counts as adding one.
   */
  public static boolean addsServedName(
      Set<String> served, Collection<String> held, Collection<String> candidate) {
    if (served.isEmpty()) {
      return true;
    }
    for (String host : served) {
      if (!covers(held, host) && covers(candidate, host)) {
        return true;
      }
    }
    return false;
  }

  static String normal(String name) {
    String value = name == null ? "" : name.strip().toLowerCase(Locale.ROOT);
    while (value.endsWith(".")) {
      value = value.substring(0, value.length() - 1);
    }
    return value;
  }
}
