package eu.wohlben.qits.certificates.client;

/** What kind of certificate the holder serves. */
public enum CertificateKind {
  /** Chains to a root of the JDK's trust store: Let's Encrypt. Browsers trust it. */
  PUBLIC,
  /**
   * qits-certificates' temporary certificate, signed by the platform CA, served until a Let's
   * Encrypt one exists. Only platform services and the qits CLI trust it.
   */
  TEMPORARY,
  /**
   * The deployer's file, when it chains to neither (the bootstrap's self-signed stand-in). Served
   * until any checked certificate replaces it.
   */
  UNTRUSTED,
  /** Made in memory at start so the listener can bind; nothing else was held. */
  PLACEHOLDER;

  /** Whether a client of the platform trusts it: {@link #PUBLIC} or {@link #TEMPORARY}. */
  public boolean trusted() {
    return this == PUBLIC || this == TEMPORARY;
  }
}
