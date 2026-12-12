# Upgrading

## From 2.0 to 2.1

- **Default key type is EC P-384.** `keyType()`, `accountKeyType()`, `Api`'s `$accountKeyType` and `coyote issue --key-type` now default to EC P-384 instead of EC P-256. From March 15, 2027, Chrome and Edge stop trusting P-256 CA keys and urge sites to move their own keys off P-256 too. Let's Encrypt recommends that ACME clients request P-384 by default.
- **Certificates on the default get reissued under new file names.** Storage keys certificates by key type, so the next `issueOrRenew()` or `coyote issue` finds no P-384 certificate, issues one and writes `{domain}.EC_P384.*` files. The old `{domain}.EC_P256.*` files are no longer renewed. Point your web server at the new files, or call `->keyType(KeyType::EC_P256)` (`--key-type ec256`) to keep the old key type.
- **Existing account keys are kept.** The account key type only applies when an ACME account is first created.
- **Certificates on a P-256 CA chain are renewed.** `needsRenewal()` and `issueOrRenew()` now report a certificate as due when a CA certificate in its chain has an ECDSA P-256 key and the certificate is still valid on March 15, 2027, when browsers stop trusting such chains. This applies once the certificate is at least 7 days old. `coyote status` warns about these certificates.
- **Chain selection avoids P-256 CA keys.** Without `preferredChain()`, `getBundle()` now takes an alternate chain when the default chain has a P-256 CA key. When `preferredChain()` matches no chain, it falls back to the first chain without one.
- **New `KeyType::RSA_3072`** (`--key-type rsa3072`), the RSA size Let's Encrypt recommends. A `match` over `KeyType` without a `default` arm needs a case for it.
- **Account key rollover keeps 3072-bit RSA keys at 3072 bits.** It used to replace any RSA key under 4096 bits with a 2048-bit key.

## From 1.x to 2.0

2.0 fixes a number of protocol bugs, and some fixes change behaviour. Most applications that use the `CoyoteCert` builder only need the first section. The low-level API and CLI changes matter if you call `Api`, the endpoints or `coyote` directly.

### Behaviour changes in the builder

- **Renewal timing.** `needsRenewal()` and `issueOrRenew()` no longer default to "30 days before expiry". When the CA offers ARI, its renewal window decides (and a window that has already passed now means "renew now"). Otherwise renewal is due once a third of the certificate's lifetime remains. Pass `$daysBeforeExpiry` to keep a fixed threshold (renew when that many days or fewer remain); it applies in addition to the ARI window.
- **Renewal on changed identifiers.** A stored certificate that doesn't cover every configured identifier, has expired or can't be parsed is renewed.
- **Identifiers are lower-cased.** Certificates stored under a mixed-case primary domain by 1.x are not found and get reissued once.
- **Profiles are checked.** A profile the CA doesn't list in its directory throws an `AcmeException` instead of being silently dropped.
- **Wildcards need dns-01.** A wildcard identifier with a handler that can't do dns-01 throws before any request is made.
- **Preferred chain.** `preferredChain()` now matches the issuer of the chain's topmost certificate exactly (case-insensitive), like certbot's `--preferred-chain`. Partial names such as `'X1'` no longer match.
- **Account contact.** `email()` is now sent to the CA as the account contact.
- **No storage.** `issue()` without `storage()` works (it registers a new ACME account on every call).
- **Unparseable certificates.** `issue()` throws an `AcmeException` when the CA returns a certificate it can't parse, instead of assuming a 90-day lifetime.
- **Self-test redirects.** The local HTTP-01 self-test follows redirects only to http and https on ports 80 and 443, as Let's Encrypt does; other redirects fail with a `DomainValidationException`.
- **Stricter domain check.** Domains longer than 253 characters, or with a trailing newline, are rejected; punycode TLDs (`xn--...`) are accepted.

### Providers

- `BuypassGo` and `BuypassGoStaging` are removed: Buypass ended its ACME service in April 2026.
- The CA's directory now takes part in what `AcmeProviderInterface` used to decide alone. This matters if you implement the interface:
  - `getCaaIdentifiers()` is merged with the directory's `caaIdentities` (an empty list still skips the CAA check).
  - `supportsProfiles()` is only consulted when the directory doesn't list its profiles.
  - `isEabRequired()` now means "send EAB credentials"; the directory's `externalAccountRequired` decides whether missing credentials are an error.

### DNS-01 handlers

- **Hetzner** now uses the Hetzner Cloud API. Create a Cloud API token in the Hetzner Console; tokens from the old DNS Console no longer work. An explicit `zoneId` is the Cloud zone ID.
- **Shell:** the cleanup command now runs once per deployed value with `{keyauth}` / `ACME_KEYAUTH` set, and commands are stopped after `timeout` seconds (default 120).
- **SSL.com:** EAB credentials are optional (`new SslCom()` works), since its directories don't require them.
- **ClouDNS** checks the credentials (`/login/login.json`) before looking up the zone, so bad credentials are reported as such. `cleanup()` now throws when ClouDNS fails to delete a record, and request errors during zone lookup are no longer swallowed.
- **Hetzner** waits for each record change (an asynchronous Cloud API action) to finish before the next one.

### Low-level API

- `RenewalInfo::get()` and `certId()` take only the certificate PEM. The cert ID follows RFC 9773 (AKI key identifier plus serial); 1.x computed an ID real CAs reject.
- `RenewalWindow::isOpen()` is true from the window start onward, including after the window has ended.
- `Certificate::revoke()` takes a `RevocationReason` instead of an int.
- `Http\Client` throws an `AcmeException` with the curl error on transport failures instead of returning a synthetic 504 response, and never resends a POST.
- `DomainValidation::status()` and `allChallengesPassed()` throw when an authorization can't be fetched.
- `Order::refresh()` and `waitUntilValid()` throw on error responses.
- `OrderData::$expires` and `DomainValidationData::$expires` are nullable; `OrderData` and `Response` are readonly classes.
- `CertificateBundleData::$fullchain` contains the leaf when the CA returns no chain (was empty).
- `DomainValidationException::challengeInvalid()` reports subproblems in the RFC 8555 shape (`type`, `detail`, `identifier`).
- `Api::accountAdapter()` returns `StorageAccountAdapter`.
- `Nonce::getNew()` throws when the CA sends no Replay-Nonce, and `Account::get()` throws `AccountNotFoundException` (a subclass of `AcmeException`) when the CA doesn't know the stored key.
- A failed connection in the local HTTP self-test is still a `DomainValidationException`, now with the transport error in the message.
- `Endpoint` subclasses: `retryAfterDelay()` is replaced by `pollDelay(?int $retryAfter, int $attempt, int $baseDelay)` (use `parseRetryAfterSeconds()` for the header), and `postSigned()` takes an extra `array $headers = []` argument, so overrides must add it.
- `Support\Arr` is now a `final` class of typed accessors (`string()`, `stringOrNull()`, `id()`, `array()`, `strings()`, `arrays()`); `accessible()`, `exists()`, `get()` and `first()` are gone.

Removed:

- `Support\LocalFileAccount`, `Interfaces\AcmeAccountInterface`, `Support\CryptRSA`, `Support\Thumbprint` (use `JsonWebKey::thumbprint(JsonWebKey::compute($pem))`), and the `CoyoteCert\Support\value()` helper function
- `Exceptions\OrderNotFoundException`, `Order::get()`, `Directory::getOrder()`
- `OrderData::withCertificateUrl()`, `withFinalized()`, `isFinalized()`, `isNotFinalized()` and the `finalized` property
- `Response::isJson()`, `Response::hasBody()`, `EcSigning::ecParamsFromKey()`
- `StorageAccountAdapter::generateNewKeys()`, `getPublicKey()` and its `keyType` constructor argument

### Storage

- `DatabaseStorage::createTableSql()` takes the PDO driver as a second argument (`mysql` by default) and now generates working SQL for PostgreSQL and SQLite; other drivers throw `InvalidArgumentException`. The MySQL table now uses `store_key` as its primary key (no `id` column, no trailing `;`).
- Existing tables keep working, provided `store_key` is the primary key or has a unique index. Hand-made SQLite or PostgreSQL tables without one fail loudly now (1.x silently added duplicate rows on SQLite).
- `DatabaseStorage` rejects PDO drivers other than mysql, pgsql and sqlite when it is constructed.
- `FilesystemStorage` writes every file except the public certificate and chain PEMs with mode 0600, including `cert.json`. Files 1.x already wrote keep their mode until they are rewritten; `chmod 600` existing `*.cert.json` files, which contain the private key.
- `DatabaseStorage` turns database errors into `StorageException` in every PDO error mode (it used to let `PDOException` through, or ignore failures in silent mode).
- `FilesystemStorage` writes atomically: a temp file next to the target is renamed over it. The directory must be writable (for a symlinked file, the directory it points into), and a rewritten file is a new file owned by the writing user. Symlinked files are written through, as before, including links whose target doesn't exist yet.

### CLI

- Errors go to stderr. Usage errors, including unknown options and missing option values, exit with `2`; `coyote status` exits with `1` when the certificate is missing or expired.
- `--provider buypass` and `--provider buypass-staging` are gone.
- `coyote revoke` no longer accepts `--zerossl-key`, `--eab-kid` or `--eab-hmac` (revocation doesn't need them).
- `--key-type` on `status` and `revoke` defaults to any stored key type.
- `--days` has no default; the renewal rule above applies, and a given `--days` applies in addition to the ARI window.
- The command classes extend a new `CoyoteCommand` base class; `IssueCommand::performIssue()` takes `?int $days`. `ListCommand` is renamed `CertsCommand` (the command is still `coyote certs`).
- The ZeroSSL key and EAB credentials can come from `ZEROSSL_API_KEY`, `ACME_EAB_KID` and `ACME_EAB_HMAC`.
- `nunomaduro/termwind` is no longer a dependency.

### Requirements

- `ext-mbstring` is no longer required.
