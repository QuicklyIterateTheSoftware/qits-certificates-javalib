# qits-certificates-client

A Quarkus service holds the platform's public wildcard certificate in memory. It gets the
certificate from qits-certificates and swaps in a new one without a restart (qits-3258).

Maven: `eu.wohlben.qits:qits-certificates-client`. The Go counterpart is the package `tlscert` in
qits-integrations-golib.

## Use it

1. Declare `tls: wildcard` in the service's `.config/qits/deployments.yml`. The deployer then
   hands the service the certificate files and turns on qits-ingress-core's TLS listener.
2. Add this dependency, and write `certificate_reload: memory` in place of
   `certificate_reload: restart`. Only an explicit `memory` tells the deployer not to redeploy the
   service for a new certificate; without the key it still redeploys every `tls: wildcard`
   service once per serial (this needs the deployer change of qits-3258, part D).
3. Give the service the oidc client `qits` (`idp:client`), as every service has. The fetch uses
   its `qits:system` bearer.

That is all. `PublicCertificateHolder` is a `CertificateSource` bean, so it replaces
qits-ingress-core's file source. `WildcardKeyStore` replaces qits-ingress-core's `WildcardTls` as the
TLS configuration `qits-wildcard`: a key manager that the TLS engine asks on every handshake. So the
next handshake gets a new certificate, and the server's TLS options never change: no reload, and no
connection dropped during a swap. A service that still registers its own `KeyStoreProvider` named
`qits-wildcard` cannot add this library (two providers for one name).

### Events (optional)

A service with qits-eventstream can react to qits-certificates' events at once. Add a listener:

```java
@ApplicationScoped
class CertificateEvents implements QitsRawEventListener {
  @Inject PublicCertificateHolder holder;
  public Set<String> signatures() { return PublicCertificateHolder.EVENTS; }
  public void onFrame(EventFrame frame) { holder.handleEvent(frame.name(), frame.payload()); }
}
```

Without it, the poll and the deadline still keep the certificate current.

### For a TLS listener of the service's own

Set `qits.certificates.client.enabled=true`. Read the certificate with `holder.held()` and listen
with `holder.whenSwapped(...)`.

### In a service's tests

The fetch needs the `qits` oidc client and the platform anchors, which a test does not have. Use
the fixture `FixedCertificatesAccess` for the tests that need a certificate. It is off until a test
profile selects it, so every other `@QuarkusTest` keeps the default:

```java
public class CertificatesProfile implements QuarkusTestProfile {
  public CertificatesProfile() {
    // bearer, trust for qits-certificates' server, public roots, platform anchors
    FixedCertificatesAccess.use("test-bearer", TestCa.trust(), Set.of(TestCa.ANCHOR), Set.of());
  }
  public Set<Class<?>> getEnabledAlternatives() { return Set.of(FixedCertificatesAccess.class); }
  public Map<String, String> getConfigOverrides() { return Map.of(/* the deployer's variables */); }
}

@QuarkusTest
@TestProfile(CertificatesProfile.class)
class MemoryCertificateTest { ... }
```

Do not write an `@ApplicationScoped` `CertificatesAccess` of your own in test sources: it replaces
the default in every `@QuarkusTest` of the module.

## What it does

**At start**, in this order:

1. It serves the deployer's files (`QITS_TLS_CERT_FILE`, `QITS_TLS_KEY_FILE`).
2. It fetches from qits-certificates. It retries after 1 s, doubling up to 30 s.

**It refuses to start** when either variable is set and the pair does not work: the other variable
is missing, a file cannot be read, or the files are not a valid certificate and key for the domain.
The error names the variable and the path. There is no fallback, so a service needs no check of
its own.

**The placeholder.** Only a service that names no files and turns the holder on itself
(`qits.certificates.client.enabled=true`) starts with a self-signed placeholder. The readiness
check `public-certificate` is DOWN until the first fetch gives a real certificate. With no files and
without that switch, there is nothing to serve, and the holder stays off.

**Later**, it fetches again:

- every `poll` (10 minutes), with `If-None-Match`;
- 7 days before the held certificate ends;
- on `CertificateIssued`, when the new certificate covers a name the service serves
  (`QITS_SERVED_HOSTS`) and the held one does not;
- on `CertificateExpiring`, when it names the held serial and a newer one exists.

**What it takes.** Every answer is checked first:

- the chain and key read, and the key belongs to the leaf;
- the serial in the answer is the leaf's;
- the leaf is valid now;
- every name lies inside `QITS_DOMAIN`;
- the leaf covers at least one served name;
- the chain leads to a public root (Let's Encrypt) or, for a temporary certificate, to the
  platform anchors.

Then these rules decide:

- A temporary certificate is never taken while a public one is held.
- While only a temporary one is held, a public one replaces it at once.
- A certificate never replaces one that ends later.
- A newer public certificate is taken only if it adds a served name, or the held one ends within
  7 days, or an event asked for it. Without `QITS_SERVED_HOSTS`, every newer one is taken.

**Acknowledgement.** Right after a swap it asks once more with the new serial. qits-certificates
counts that 304 as taken and stops warning the service (`CertificateExpiring`) about the old one.
While it ignores a newer certificate it sends both serials, which acknowledges nothing.

**The fetch** goes only to an `https` URL. The server must chain to the platform anchors; no public
CA is trusted for it. The service's own bearer goes with it. After a 401 it gets a new bearer once.
The key is never logged.

## Settings

All are optional. A key the service sets always wins: the library ships no config source, only
mapping defaults.

| Key | Default | Meaning |
| --- | --- | --- |
| `qits.certificates.client.enabled` | unset | Unset: fetch when a TLS listener uses the holder. `true`: fetch from start. `false`: never fetch. |
| `qits.certificates.client.url` | `https://${QITS_ENVIRONMENT:dev}-qits-certificates:8443/certificates/api/public-certificate` | API A1. Must be `https`. |
| `qits.certificates.client.poll` | `10m` | Time between fetches. `0` turns the poll off. |
| `qits.certificates.client.timeout` | `10s` | One request's timeout. |

From the deployer: `QITS_TLS_CERT_FILE`, `QITS_TLS_KEY_FILE`, `QITS_RESOURCE_CERTIFICATE_SERIAL`,
`QITS_SERVED_HOSTS`, `QITS_DOMAIN`.

## Build

```
./mvnw verify
```

The suite needs no docker and no network. It makes its own CAs, runs a fake qits-certificates and
checks the pact against pact-jvm's mock server.

## Contract

`pacts/qits-certificates-javalib_qits-certificates-service.json` is the consumer pact against API
A1. It is built from qits-certificates-service's golden masters. Run the suite with
`-Dgolden.update=true` to rewrite it.
