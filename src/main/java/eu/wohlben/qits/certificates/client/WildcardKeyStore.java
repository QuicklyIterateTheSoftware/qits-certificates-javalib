package eu.wohlben.qits.certificates.client;

import eu.wohlben.qits.ingress.DirectIngress;
import eu.wohlben.qits.ingress.tls.WildcardTls;
import io.quarkus.tls.KeyStoreAndKeyCertOptions;
import io.quarkus.tls.KeyStoreProvider;
import io.smallrye.common.annotation.Identifier;
import io.vertx.core.Vertx;
import io.vertx.core.net.KeyCertOptions;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import java.security.KeyStore;
import org.eclipse.microprofile.config.Config;
import org.jboss.logging.Logger;

/**
 * The TLS configuration {@value WildcardTls#NAME} as a key manager over the holder (qits-3258).
 * It replaces qits-ingress-core's {@code WildcardTls}, a default bean that builds a key store from
 * the PEM pair and reloads it on each change. Here the TLS engine asks {@link HeldKeyManager} on
 * every handshake, so the server's TLS options never change: no reload, and no connection dropped
 * while a server swaps them.
 *
 * <p>Off (direct ingress not active) it answers no key store, as {@code WildcardTls} does.
 */
@ApplicationScoped
@Identifier(WildcardTls.NAME)
public class WildcardKeyStore implements KeyStoreProvider {

  private static final Logger LOG = Logger.getLogger(WildcardKeyStore.class);

  @Inject PublicCertificateHolder holder;

  @Inject Config config;

  private volatile HeldKeyManager keyManager;

  @Override
  public KeyStoreAndKeyCertOptions getKeyStore(Vertx vertx) {
    if (!serves(config)) {
      return null;
    }
    HeldKeyManager manager = keyManager;
    if (manager == null) {
      manager = new HeldKeyManager(holder::held);
      keyManager = manager;
      holder.serveInMemory();
      LOG.infof(
          "TLS configuration %s serves the public certificate from memory, per handshake",
          WildcardTls.NAME);
    }
    return new KeyStoreAndKeyCertOptions(snapshot(holder.held()), KeyCertOptions.wrap(manager));
  }

  /**
   * Whether 443 is served: decided at run time from the deployer's variables, as qits-ingress-core
   * decides it, never from a build-time value.
   */
  static boolean serves(Config config) {
    return DirectIngress.active(name -> config.getOptionalValue(name, String.class).orElse(null));
  }

  /**
   * A key store of the pair held now. Quarkus wants one beside the options; nothing serves from it.
   */
  static KeyStore snapshot(HeldCertificate held) {
    try {
      KeyStore store = KeyStore.getInstance("PKCS12");
      store.load(null, null);
      store.setKeyEntry(
          HeldKeyManager.ALIAS_PREFIX + held.serial(),
          held.key(),
          new char[0],
          held.chain().toArray(java.security.cert.X509Certificate[]::new));
      return store;
    } catch (Exception impossible) {
      throw new IllegalStateException("no in-memory key store can be built in this JVM", impossible);
    }
  }
}
