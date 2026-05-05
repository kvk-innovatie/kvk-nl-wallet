# NL-wallet WE BUILD Interopability Test Bed Conformance

This document describes every code/configuration change on the working tree
since this NL-wallet commit: https://github.com/MinBZK/nl-wallet/tree/87b91318bb8ab11792c50a8ed993e25db09b9495 ([NL-wallet repo](https://github.com/MinBZK/nl-wallet) at 10-04-2026 12:15:37 UTC). Including, the reasoning behind each change, a mapping between the changes, and the relation with the WE BUILD Interopability Test Bed (ITB) test
cases.

You can find the WE BUILD ITB conformance_report.pdf in the root folder. Note, we skipped the 3 optional test cases, as DIDs are not mandatory.

The goal of these changes is to make the NL-Wallet compliant to the WE BUILD
ITB (https://dev-i4mlab.aegean.gr/itb/). The
test bed does not carry NL-specific X.509 extensions, NL-wallet signed VC type
metadata, or trust anchors, and it speaks slightly different OID4VCI /
OpenID4VP profile dialects than the NL-wallet production stack. The adaptations therefore
focus on interop tolerance and are gated behind the existing
`allow_insecure_url` cargo feature so production builds stay strict.

---

## 1. Summary

The differences can be put into eight themes:

| # | Theme | Why it was needed |
|---|---|---|
| 1 | VCT renaming `urn:eudi:pid:nl:1` to `urn:eu.europa.ec.eudi:pid:1` | The WE BUILD verifier asks for the EUDI canonical VCT. The NL-specific value does not match the DCQL query. |
| 2 | OpenSSL backwards compatability in `scripts/utils.sh` | `-not_before/-not_after` requires OpenSSL ≥ 3.4. Falls back to `-days` on Ubuntu 24.04. |
| 3 | A new external credential offer flow (`openid-credential-offer://…`) | The existing issuance code path requires signed type-metadata + an `IssuerRegistration` X.509 extension. ITB ships neither. A parallel minimum-viable issuance pipeline is added. |
| 4 | Verifier-side relaxations under `allow_insecure_url` | ITB verifier certs are not in the NL-wallet trust anchors, lack `reader_registration`, and use `direct_post` (not `direct_post.jwt`).  |
| 5 | mdoc namespace `:mso_mdoc` suffix handling | WE BUILD ITB (and also ARF) convention suffixes mdoc namespaces with `:mso_mdoc`. The NL-wallet internal attribute paths used the unsuffixed VCT. Now both are supported. |
| 6 | Storage robustness for externally-issued credentials | A stored ITB credential triggers panics in attestation/issuer-registration parsing. Replaced panics with permissive fallbacks so the dashboard renders. |
| 7 | Disclosure-side preference for wallet provider managed credentials | When both a wallet provider issued and an externally issued copy exist for the same VCT, sort the wallet provider one first so verifiable presentation signing succeeds. |
| 8 | New `ssri` workspace dependency | Required to compute SD-JWT VC metadata integrity hashes for the synthesized type metadata. |


---

## 2. Detailed change list

### 2.1. VCT identifier renaming (theme #1)

| File | What changed |
|---|---|
| [scripts/devenv/eudi_pid_nl_1.json](scripts/devenv/eudi_pid_nl_1.json) | `vct` value renamed |
| [scripts/devenv/pid_issuer.toml.template](scripts/devenv/pid_issuer.toml.template) | `[attestation_settings."…"]` keys renamed |
| [scripts/devenv/wallet-config.json.template](scripts/devenv/wallet-config.json.template) | `pid_attributes` keys renamed |
| [scripts/devenv/wallet_provider.toml.template](scripts/devenv/wallet_provider.toml.template) | `[recovery_code_paths]` key renamed |
| [wallet_core/wallet/default-wallet-config.json](wallet_core/wallet/default-wallet-config.json) | `pid_attributes` keys renamed |
| [wallet_core/wallet_provider/wallet_provider.example.toml](wallet_core/wallet_provider/wallet_provider.example.toml) | `[recovery_code_paths]` key renamed |
| [wallet_core/wallet_server/pid_issuer/src/pid/constants.rs](wallet_core/wallet_server/pid_issuer/src/pid/constants.rs) | `PID_ATTESTATION_TYPE` constant changed |

The WE BUILD verifier issues DCQL queries for the VCT
`urn:eu.europa.ec.eudi:pid:1`. NL-wallet local devenv was issuing PIDs with
`urn:eudi:pid:nl:1`, so disclosure could never match. Aligning the dev VCT with
the WE BUILD (also EUDI in general) value lets the same wallet issued PID be presented to either
the NL-wallet relying party or the WE BUILD ITB verifier.

---

### 2.2. OpenSSL fallback in [scripts/utils.sh](scripts/utils.sh) (theme #2)

The CA-generation function used `openssl req -not_before/-not_after`, which
require OpenSSL ≥ 3.4. Ubuntu 24.04 ships OpenSSL 3.0. The script now sniffs
the binary's help output and falls back to `-days 365` on older OpenSSL (this was needed to make the NL-wallet run on my machine).

---

### 2.3. External credential-offer flow (theme #3)

A complete OID4VCI client lives in
[wallet_core/wallet/src/wallet/disclosure_based_issuance.rs](wallet_core/wallet/src/wallet/disclosure_based_issuance.rs)
behind `#[cfg(feature = "allow_insecure_url")]`. Three new public methods:

- **`start_credential_offer_issuance(uri)`**, handles
  `openid-credential-offer://…` URIs end-to-end up to (but not including) the
  credential request:
  1. Parses the offer (inline or via `credential_offer_uri`).
  2. Discovers `/.well-known/openid-credential-issuer` and
     `/.well-known/oauth-authorization-server` metadata.
  3. Branches on grant type:
     - **Pre-authorized**: posts pre-authorized code to `/token`.
     - **Authorization code**: implements full PKCE + PAR + `/authorize`,
       captures the `code` from the 302 Location header, then posts to `/token`.
  4. Stores the resulting `access_token` + `c_nonce` in `pending_credential_offer`
     (a new field on `Wallet`) and returns to the UI for PIN entry.
- **`accept_credential_offer_issuance(pin)`**, completes the flow:
  1. Validates PIN, prepares the remote WSCD.
  2. Asks the wallet provider to generate a holder key and sign an OID4VCI proof JWT
     (this is what binds the credential to a wallet provider managed key, so VP signing
     works later).
  3. Optionally fetches a fresh `c_nonce` from `/nonce` (newer OID4VCI drafts).
  4. Posts to `/credential`. Retries once on `invalid_nonce` using the fresh
     nonce returned in the error body.
  5. Detects format from the credential string (`~` ⇒ SD-JWT, otherwise mdoc):
     - **SD-JWT path**: splices a placeholder x5c into the header if missing
       (NL-wallet storage type is `HeaderWithX5c`), then `dangerous_parse_unverified`
       the SD-JWT, builds **synthetic VC type metadata** from the actually
       disclosed claims, derives an `Organization` from the `iss` claim, and
       stores via `insert_credentials`.
     - **mdoc path** (`store_external_mdoc_credential`): base64url-decodes,
       CBOR-deserializes into `IssuerSigned`, parses the MSO unverified, builds
       per-namespace synthetic metadata that mirrors the actual entries (with
       proper JSON-Schema type mapping for `bool`/`integer`/`tdate`/etc.),
       wraps as `IssuedCredential::MsoMdoc`, stores via `insert_credentials`.
- **`reject_credential_offer_issuance()`** discards `pending_credential_offer`.

Supporting changes:

- [wallet_core/lib/openid4vc/src/issuance_session.rs](wallet_core/lib/openid4vc/src/issuance_session.rs)
  adds `IssuedCredentialCopies::new_single` (used to wrap the single returned
  credential without going through the standard issuance state machine).
- [wallet_core/wallet/src/wallet/mod.rs](wallet_core/wallet/src/wallet/mod.rs)
  adds `pending_credential_offer: Option<PendingCredentialOffer>`.
- [wallet_core/wallet/src/wallet/init.rs](wallet_core/wallet/src/wallet/init.rs)
  initialises it to `None`.
- [wallet_core/wallet/src/wallet/uri.rs](wallet_core/wallet/src/wallet/uri.rs)
  adds the `UriType::CredentialOffer` variant and recognises both
  `openid4vp://` (Disclosure) and `openid-credential-offer://` URIs.
- [wallet_core/wallet/Cargo.toml](wallet_core/wallet/Cargo.toml) adds
  `ssri.workspace = true` (used to hash the synthesized type metadata).

The flow is exposed to Flutter via three new functions in
[wallet_core/flutter_api/src/api/full.rs](wallet_core/flutter_api/src/api/full.rs):
`start_credential_offer_issuance`, `accept_credential_offer_issuance`,
`reject_credential_offer_issuance`. The corresponding Dart bindings are
re-generated by `flutter_rust_bridge`.

UI side:

- New file
  [wallet_app/lib/src/domain/usecase/issuance/impl/accept_credential_offer_issuance_usecase_impl.dart](wallet_app/lib/src/domain/usecase/issuance/impl/accept_credential_offer_issuance_usecase_impl.dart)
  bridges the PIN-page: `core.acceptCredentialOfferIssuance(pin)` call.
- [wallet_app/lib/src/feature/issuance/argument/issuance_screen_argument.dart](wallet_app/lib/src/feature/issuance/argument/issuance_screen_argument.dart)
  now has an `isCredentialOffer` flag.
- [wallet_app/lib/src/feature/issuance/bloc/issuance_event.dart](wallet_app/lib/src/feature/issuance/bloc/issuance_event.dart)
  three events added:
  `IssuanceCredentialOfferAccepted`, `IssuanceCredentialOfferRejected`,
  `IssuancePinForCredentialOfferConfirmed`.
- [wallet_app/lib/src/feature/issuance/bloc/issuance_state.dart](wallet_app/lib/src/feature/issuance/bloc/issuance_state.dart)
  now has two more states:
  `IssuanceCredentialOfferConfirmation` (review-and-accept page) and
  `IssuanceProvidePinForCredentialOffer` (PIN entry).
- [wallet_app/lib/src/feature/issuance/bloc/issuance_bloc.dart](wallet_app/lib/src/feature/issuance/bloc/issuance_bloc.dart)
  routes credential-offer URIs through `core.startCredentialOfferIssuance`
  instead of the standard issuance use case.
- [wallet_app/lib/src/feature/issuance/issuance_screen.dart](wallet_app/lib/src/feature/issuance/issuance_screen.dart)
  renders both new states.
- [wallet_app/lib/src/data/repository/qr/core/core_qr_repository.dart](wallet_app/lib/src/data/repository/qr/core/core_qr_repository.dart)
  and
  [wallet_app/lib/src/data/repository/uri/core/core_uri_repository.dart](wallet_app/lib/src/data/repository/uri/core/core_uri_repository.dart)
  route the new `IdentifyUriResult.CredentialOffer` to the issuance flow with
  `isCredentialOffer: true`.
- [wallet_app/lib/src/navigation/wallet_routes.dart](wallet_app/lib/src/navigation/wallet_routes.dart)
  forwards `argument.isCredentialOffer` into the BLoC's start event.


---

### 2.4. Verifier-side relaxations with `allow_insecure_url` (theme #4)

[wallet_core/lib/openid4vc/src/openid4vp.rs](wallet_core/lib/openid4vc/src/openid4vp.rs):

- Verifier cert chain: if `parse_and_verify_against_trust_anchors` fails
  (e.g. ITB cert chains up to a root NL-wallet does not trust), fall back to
  `dangerous_parse_unverified`. Production path unchanged.
- `response_mode`: accept both `direct_post` and `direct_post.jwt`. The
  previous code accepted only `direct_post.jwt`; changed needed as ITB sends `direct_post`.

[wallet_core/lib/openid4vc/src/disclosure_session/client.rs](wallet_core/lib/openid4vc/src/disclosure_session/client.rs):

- `reader_registration` extension: when missing on the verifier cert,
  synthesize a permissive `ReaderRegistration` whose `authorized_attributes`
  exactly cover what the verifier just asked for. This keeps
  `verify_requested_attributes` honest without silently accepting unverified
  reader authority in production.
- `session_type` query param: tolerate its absence on `request_uri` (ITB
  does not include it). Derive the session type from the URI source: scanned QR
  ⇒ CrossDevice, deep-link ⇒ SameDevice. When the query param is present it is
  still cross-checked.

[wallet_core/lib/openid4vc/src/disclosure_session/session.rs](wallet_core/lib/openid4vc/src/disclosure_session/session.rs):

- `direct_post` response sending: when feature is on, send the VP token as
  form-encoded `vp_token` + `state` instead of JWE-wrapping. New trait method
  `send_authorization_response_direct_post` (added to
  [mod.rs](wallet_core/lib/openid4vc/src/disclosure_session/message_client/mod.rs),
  [http.rs](wallet_core/lib/openid4vc/src/disclosure_session/message_client/http.rs),
  [mock.rs](wallet_core/lib/openid4vc/src/disclosure_session/message_client/mock.rs)).

[wallet_core/lib/openid4vc/src/disclosure_session/message_client/http.rs](wallet_core/lib/openid4vc/src/disclosure_session/message_client/http.rs):

- Lenient error decoding: ITB sometimes returns 4xx with bodies that
  do not match the NL-wallet strict `DisclosureErrorResponse<T>` enum. Read the body
  once, attempt the decode, and if it fails surface the raw body in
  `tracing::warn!` rather than crashing the whole HTTP stack.

[wallet_core/lib/attestation_data/src/verifier_certificate.rs](wallet_core/lib/attestation_data/src/verifier_certificate.rs):

- New `VerifierCertificate::new_unverified(cert, registration)` constructor,
  used by the cert-fallback above to build a verifier cert from a synthetic
  registration.

---

### 2.5. mdoc `:mso_mdoc` namespace handling (theme #5)

[wallet_core/lib/attestation_data/src/attributes.rs](wallet_core/lib/attestation_data/src/attributes.rs):

- `from_mdoc_attributes` strips `:mso_mdoc` from each namespace key before
  matching against the metadata's claim paths. Uses `replace` rather than
  `strip_suffix` so nested namespaces like `…:pid:1:mso_mdoc.address` map
  cleanly to `…:pid:1.address`.

[wallet_core/lib/attestation_data/src/credential_payload.rs](wallet_core/lib/attestation_data/src/credential_payload.rs):

- `to_mdoc` appends `:mso_mdoc` to the attestation_type when serialising
  (so the doc_type/namespace match what verifiers expect).
- `split_mdoc` strips `:mso_mdoc` from the MSO doc_type when reading back.

[wallet_core/wallet/src/wallet/disclosure.rs](wallet_core/wallet/src/wallet/disclosure.rs):

- `fetch_candidate_attestations` strips `:mso_mdoc` from `credential_types`
  before storage lookup, so a verifier query for
  `urn:eu.europa.ec.eudi:pid:1:mso_mdoc` matches NL-wallet storing
  `urn:eu.europa.ec.eudi:pid:1` mdoc.

---

### 2.6 Storage robustness (theme #6)

Externally-issued credentials lack NL-wallet X.509 extensions and the NL-wallet metadata is
synthetic, which violated `expect()`/`unwrap()` assumptions in the
storage layer. Replaced with permissive fallbacks:

[wallet_core/wallet/src/storage/attestation_copy.rs](wallet_core/wallet/src/storage/attestation_copy.rs):

- `attestation_presentation_from_issuer_signed` and
  `attestation_presentation_from_sd_jwt`: on conversion error, build an
  empty-attribute presentation so the card still renders on the dashboard.
- `issuer_registration`: when the cert lacks `IssuerRegistration`, build one
  from the SD-JWT `iss` claim (or a placeholder for mdoc).
- `is_externally_issued()`: new helper that flags credentials whose key id
  starts with `external:`.

[wallet_core/wallet/src/storage/database_storage.rs](wallet_core/wallet/src/storage/database_storage.rs):

- Wallet-event reconstruction tolerates missing `ReaderRegistration` on the
  relying party cert.
- `create_attestation_copy_models` for mdoc tolerates a missing/unparseable
  issuer cert with a placeholder Distinguished Name.

---

### 2.7 Disclosure: prefer wallet provider managed candidates (theme #7)

[wallet_core/wallet/src/wallet/disclosure.rs](wallet_core/wallet/src/wallet/disclosure.rs):

When both a wallet provider issued and an externally-issued copy of the same VCT exist
in storage, sort wallet provider managed candidates first. The default selection
(index 0) then picks the wallet provider managed credential. Necessary because the wallet provider
cannot sign with a key it does not manage. The user still sees both options.

---

### 2.8 New `ssri` workspace dependency (theme #8)

[wallet_core/wallet/Cargo.toml](wallet_core/wallet/Cargo.toml) adds
`ssri.workspace = true`. Used by the credential-offer flow to compute
`Integrity` hashes over the synthesized VC type metadata
(`TypeMetadataDocuments::into_normalized` requires it).

---

## 3. Test cases enabled by these changes

For each test case below, the table lists the changes it relies on.
Code references use theme numbers from paragraph 1.

### 3.1 VCI test cases (issuance from WE BUILD ITB to NL-wallet)

#### **VCI-001: Authorization code flow sd-jwt JWK signature**
> OAuth2 auth-code + PKCE; issuer signs SD-JWT with `jwk` header and embeds the
> public JWK in the JOSE header.

| Change theme | Why this test case needs it |
|---|---|
| #3 (credential-offer flow) | The whole flow lives behind `start_credential_offer_issuance`. |
| #3 (PKCE + PAR + `/authorize` 302 capture) | This test case takes the auth-code branch. |
| #3 (`ensure_sd_jwt_x5c` placeholder splicing) | The issuer signs with `jwk` only, no `x5c` chain. NL-wallet storage type bakes in `HeaderWithX5c`, so we splice a placeholder DER cert into the header before parsing (signature verification is skipped via `dangerous_parse_unverified`). |
| #3 (synthetic VC type metadata) | The issuer doesn't ship NL-wallet `TypeMetadataDocuments` blob. |
| #3 (nonce-endpoint + `invalid_nonce` retry) | Newer OID4VCI drafts require fetching a fresh `c_nonce` from the dedicated endpoint; the token-response `c_nonce` is unreliable. |
| #6 (storage fallbacks) | Stored credential lacks NL-wallet `IssuerRegistration` extension; without the fallback the dashboard would panic on display. |

#### **VCI-001: Authorization code flow sd-jwt JWK-KID signature**
> Same as above but with a `kid` in the header; public key is resolvable via
> the issuer's `/jwks` endpoint.

Same change set as VCI-001 (jwk). The `ensure_sd_jwt_x5c` placeholder splice
also covers this case (the header still lacks `x5c`, only `kid`).

#### **VCI-001: Authorization code flow sd-jwt x509 signature**
> Same flow but issuer signs with an x509 certificate and includes `x5c` in the
> header.

| Change theme | Why this test case needs it |
|---|---|
| #3 (credential-offer flow + PKCE + PAR) | Entry path. |
| #3 (synthetic VC type metadata) | Issuer doesn't ship NL-wallet metadata blob. |
| #3 (nonce-endpoint handling) | Same as above. |
| #6 (storage fallbacks) | Same, issuer cert lacks `IssuerRegistration`. |

`ensure_sd_jwt_x5c` is a no-op here because `x5c` is already present.

#### **VCI-004: Authorization code flow sd-jwt did:web signature**
This test case is optional in the WE BUILD ITB and also skipped by this NL-wallet integration. Because DIDs are not mandatory by any means (ARF, eIDAS, ETSI, etc.).

#### **VCI-005: Authorization code flow mdoc x509**
> ISO 18013-5 mDL credential (`mso_mdoc` format) with COSE Sign1, x509-signed.

| Change theme | Why this test case needs it |
|---|---|
| #3 (credential-offer flow + PKCE + PAR) | Entry path. |
| #3 (`store_external_mdoc_credential`) | The non-`~` branch of the credential parser handles base64url-encoded CBOR `IssuerSigned`. |
| #3 (per-namespace synthetic metadata with JSON-Schema type mapping) | Required so `create_from_mdoc` succeeds. |
| #5 (`:mso_mdoc` namespace handling) | mdoc namespaces from ITB are suffixed; NL-wallet internal paths are not. |
| #6 (storage fallbacks for missing `IssuerRegistration`) | Same. |
| #6 (`database_storage` placeholder Distinguished Name) | mdoc cert chain may not parse via NL-wallet `signing_cert`; placeholder Distinguished Name avoids the panic. |

#### **VCI-006: Pre-authorized code flow sd-jwt x509**
> Pre-authorized code; no transaction code; x509-signed.

| Change theme | Why this test case needs it |
|---|---|
| #3 (credential-offer flow, pre-authorized branch) | Skips the auth-code/PKCE/PAR machinery; posts pre-authorized code straight to `/token`. |
| #3 (synthetic VC type metadata) | Same. |
| #3 (nonce-endpoint handling) | Same. |
| #6 (storage fallbacks) | Same. |

#### **VCI-007: Pre-authorized code flow tx_code sd-jwt x509**
> Pre-authorized code with transaction code (PIN/tx_code).

Same as VCI-006. The `TokenRequestGrantType::PreAuthorizedCode` builder is
shared between the `PreAuthorizedCode` and `Both` grant variants in the
`match` on `grants`. The wallet PIN doubles as the user-facing tx_code in
this flow.

#### **VCI-008: Pre-authorized code flow mdoc x509**
> Pre-authorized + ISO 18013-5 mDL.

Combines the pre-authorized branch (theme #3) with the mdoc storage path
(theme #3: `store_external_mdoc_credential`) and the namespace-suffix
handling (theme #5). All storage fallbacks (theme #6) apply.

---

### 3.2 VP test cases (verification of attestation by the WE BUILD ITB)

All VP test cases share the same baseline relaxations (theme #4):

- Verifier cert chain validation falls back to `dangerous_parse_unverified` on
  `UnknownIssuer`.
- Missing `reader_registration` X.509 extension, synthesized
  `ReaderRegistration` from the requested attributes.
- Lenient JSON decoding of error responses.

Per-test deltas:

#### **VP-001: DCQL VP request, x509 client_id_scheme, `direct_post` response mode**
> `urn:eu.europa.ec.eudi:pid:1` with `family_name` claim. Wallet replies via
> direct_post; verifier checks key-binding JWT, holder binding, selective
> disclosure, etc.

| Change theme | Why this test case needs it |
|---|---|
| #1 (VCT renaming) | The verifier asks for `urn:eu.europa.ec.eudi:pid:1`. |
| #4 (`direct_post` response mode acceptance) | Production code only accepted `direct_post.jwt`. |
| #4 (`send_authorization_response_direct_post`) | Form-encoded VP-token POST. |
| #4 (synthesized `ReaderRegistration`) | ITB cert lacks the extension. |
| #4 (verifier cert chain fallback) | ITB cert chains up to a non-trusted root. |
| #6 (storage fallbacks) | The PID being presented may itself be externally-issued. |
| #7 (wallet provider managed first ordering) | Ensures the wallet provider issued PID is the default selection so VP signing succeeds. |

#### **VP-002: DCQL VP request, x509 + `direct_post.jwt`**
> Same as VP-001 but JWE-wrapped response.

Same as VP-001 except the `direct_post` branch in
[session.rs](wallet_core/lib/openid4vc/src/disclosure_session/session.rs) is
not taken — the existing JWE-wrapping path is used. The other relaxations
(verifier cert, reader registration, lenient error decoding) still apply
because ITB still issues the `direct_post.jwt` request.

#### **VP-003: DCQL VP request, x509, `direct_post`, **GET** request_uri method**
> Wallet fetches the VP request JWT via GET (no `request_uri_method=post`).

| Change theme | Why this test case needs it |
|---|---|
| All of VP-001's needs | Same. |
| #4 (`session_type` query param tolerance) | ITB's GET `request_uri` does not include `session_type`. The fallback derives it from the URI source. |

#### **VP-005: DCQL VP request, **DID Web** client_id_scheme, `direct_post`**
This test case is optional in the WE BUILD ITB and also skipped by this NL-wallet integration. Because DIDs are not mandatory by any means (ARF, eIDAS, ETSI, etc.).

#### **VP-006: DCQL VP request, DID Web, `direct_post`, GET request_uri**
This test case is optional in the WE BUILD ITB and also skipped by this NL-wallet integration. Because DIDs are not mandatory by any means (ARF, eIDAS, ETSI, etc.).

#### **VP-007: DCQL VP request, **mdoc**, x509, `direct_post`, GET request_uri**
> mdoc-format credential (`urn:eu.europa.ec.eudi:pid:1:mso_mdoc`) presented via
> direct_post, fetched via GET.

| Change theme | Why this test case needs it |
|---|---|
| All of VP-001's needs | Same. |
| #4 (`session_type` tolerance) | GET request_uri. |
| #5 (`:mso_mdoc` namespace stripping in `from_mdoc_attributes`) | Verifier asks for `urn:eu.europa.ec.eudi:pid:1:mso_mdoc`, NL-wallet storage has `urn:eu.europa.ec.eudi:pid:1`. |
| #5 (`:mso_mdoc` stripping in `fetch_candidate_attestations`) | Otherwise the storage lookup never matches the verifier's credential type. |
| #5 (`:mso_mdoc` round-tripping in `to_mdoc`/`split_mdoc`) | Maintains correct doc_type when the response device-response is generated. |

---

## 4. Mapping: changes made compared to WE BUILD test cases

| Change (# theme) | Test cases that needed it |
|---|---|
| #1 VCT renaming | All VP-* (verifier asks for the canonical VCT). |
| #2 OpenSSL fallback | None directly — but required to spin up the local devenv on Ubuntu 24.04, which all tests need. |
| #3 Credential-offer flow (general) | All VCI-* test cases. |
| #3 — auth-code + PKCE + PAR branch | VCI-001 (jwk, jwk-kid, x509), VCI-004, VCI-005. |
| #3 — pre-authorized branch | VCI-006, VCI-007, VCI-008. |
| #3 — mdoc storage path | VCI-005, VCI-008. |
| #3 — `ensure_sd_jwt_x5c` placeholder splicing | VCI-001 (jwk, jwk-kid), VCI-004 (DID-Web). |
| #3 — synthetic VC type metadata | All VCI-*. |
| #3 — nonce-endpoint + `invalid_nonce` retry | All VCI-*. |
| #4 Verifier-side relaxations (chain, registration, lenient errors) | All VP-*. |
| #4 — `direct_post` response mode | VP-001, VP-003, VP-005, VP-006, VP-007. |
| #4 — `session_type` tolerance | VP-003, VP-006, VP-007. |
| #4 — DID-Web chain fallback | VP-005, VP-006. |
| #5 `:mso_mdoc` namespace handling | VP-007, VCI-005, VCI-008. |
| #6 Storage fallbacks | All VCI-* (stored ITB credentials must render on the dashboard). All VP-* (when the presented credential was originally issued via VCI-*). |
| #7 wallet provider first managed ordering | All VP-* (so the default selection is signable). |
| #8 `ssri` dependency | All VCI-* (required to build synthetic metadata). |

---

## 5. Production safety

Everything that relaxes a security check is gated behind
`#[cfg(feature = "allow_insecure_url")]`. The default Cargo build of the
wallet/wallet provider does not enable this feature, so:

- Verifier cert chain validation is still strict.
- `reader_registration` is still required.
- `direct_post` (without JWT) is still rejected.
- `session_type` is still required on `request_uri`.
- HTTP error responses are still strictly decoded.
- The credential-offer flow is unreachable: the three `flutter_api`
  entry-points return `anyhow::bail!("…requires allow_insecure_url feature")`.

The storage fallbacks (theme #6) and the `:mso_mdoc` handling (theme #5) are
not gated, they are unconditional, because they only kick in for malformed
input that previously would have panicked. Keeping the panic in production is
unsafe (a bad credential should not crash the wallet); the fallbacks degrade
gracefully to "card renders blank" instead.

---