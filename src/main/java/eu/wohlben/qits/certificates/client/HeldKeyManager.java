package eu.wohlben.qits.certificates.client;

import java.net.Socket;
import java.security.Principal;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.Supplier;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.X509ExtendedKeyManager;

/**
 * Serves the held certificate per handshake (qits-3258): the TLS engine asks it on every new
 * connection, so a swapped certificate is served from the next handshake on, with no reload of the
 * server's TLS options. The same pattern as qits-egress' {@code SniKeyManager}.
 *
 * <p>The alias names the serial ({@code qits-public#<serial>}), and the last few certificates stay
 * known, so a handshake that chose an alias just before a swap still gets that certificate's chain
 * and key together.
 */
final class HeldKeyManager extends X509ExtendedKeyManager {

  static final String ALIAS_PREFIX = "qits-public#";

  private static final int KEEP = 4;

  private final Supplier<HeldCertificate> current;

  private final Map<String, HeldCertificate> recent =
      new LinkedHashMap<>() {
        @Override
        protected boolean removeEldestEntry(Map.Entry<String, HeldCertificate> eldest) {
          return size() > KEEP;
        }
      };

  HeldKeyManager(Supplier<HeldCertificate> current) {
    this.current = current;
  }

  /** The alias for the held certificate when its key fits {@code keyType}, else null. */
  private String alias(String keyType) {
    HeldCertificate held = current.get();
    if (held == null || !fits(held.key(), keyType)) {
      return null;
    }
    String alias = ALIAS_PREFIX + held.serial();
    synchronized (recent) {
      recent.put(alias, held);
    }
    return alias;
  }

  private static boolean fits(PrivateKey key, String keyType) {
    String algorithm = key.getAlgorithm();
    return algorithm.equalsIgnoreCase(keyType)
        || ("RSA".equalsIgnoreCase(algorithm) && "RSASSA-PSS".equalsIgnoreCase(keyType));
  }

  private HeldCertificate held(String alias) {
    synchronized (recent) {
      return alias == null ? null : recent.get(alias);
    }
  }

  @Override
  public String chooseEngineServerAlias(String keyType, Principal[] issuers, SSLEngine engine) {
    return alias(keyType);
  }

  @Override
  public String chooseServerAlias(String keyType, Principal[] issuers, Socket socket) {
    return alias(keyType);
  }

  @Override
  public String[] getServerAliases(String keyType, Principal[] issuers) {
    String alias = alias(keyType);
    return alias == null ? null : new String[] {alias};
  }

  @Override
  public X509Certificate[] getCertificateChain(String alias) {
    HeldCertificate held = held(alias);
    return held == null ? null : held.chain().toArray(X509Certificate[]::new);
  }

  @Override
  public PrivateKey getPrivateKey(String alias) {
    HeldCertificate held = held(alias);
    return held == null ? null : held.key();
  }

  /** This server presents no client certificate. */
  @Override
  public String[] getClientAliases(String keyType, Principal[] issuers) {
    return null;
  }

  @Override
  public String chooseClientAlias(String[] keyType, Principal[] issuers, Socket socket) {
    return null;
  }

  @Override
  public String chooseEngineClientAlias(String[] keyType, Principal[] issuers, SSLEngine engine) {
    return null;
  }
}
