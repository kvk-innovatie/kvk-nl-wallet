use std::sync::Arc;

use tracing::info;
use tracing::instrument;

use attestation_data::auth::Organization;
use error_category::ErrorCategory;
use error_category::sentry_capture_error;
use http_utils::client::TlsPinningConfig;
use openid4vc::PostAuthResponseErrorCode;
use openid4vc::credential::CredentialOfferContainer;
use openid4vc::credential::OPENID4VCI_CREDENTIAL_OFFER_URL_SCHEME;
use openid4vc::disclosure_session::DisclosureClient;
use openid4vc::disclosure_session::DisclosureSession;
use openid4vc::disclosure_session::VpClientError;
use openid4vc::disclosure_session::VpMessageClientError;
use openid4vc::issuance_session::IssuanceSession as Openid4vcIssuanceSession;
use openid4vc::oidc::OidcClient;
use openid4vc::token::TokenRequest;
use openid4vc::token::TokenRequestGrantType;
use platform_support::attested_key::AttestedKeyHolder;
use update_policy_model::update_policy::VersionState;
use wallet_account::NL_WALLET_CLIENT_ID;
use wallet_configuration::wallet_config::WalletConfiguration;

use crate::account_provider::AccountProviderClient;
use crate::attestation::AttestationPresentation;
use crate::errors::UpdatePolicyError;
use crate::repository::Repository;
use crate::repository::UpdateableRepository;
use crate::storage::Storage;
use crate::wallet::Session;

use super::DisclosureError;
use super::IssuanceError;
use super::Wallet;
use super::disclosure::RedirectUriPurpose;

#[derive(Debug, thiserror::Error, ErrorCategory)]
#[category(defer)]
pub enum DisclosureBasedIssuanceError {
    #[error("disclosure failed: {0}")]
    Disclosure(#[from] DisclosureError),
    #[error("retrieving attribute previews failed: {0}")]
    Issuance(#[from] IssuanceError),
    #[error("missing redirect URI from verifier response")]
    #[category(critical)]
    MissingRedirectUri(Box<Organization>),
    #[error("missing query in redirect URI")]
    #[category(critical)]
    MissingRedirectUriQuery(Box<Organization>),
    #[error("failed to deserialize Credential Offer: {0}")]
    #[category(pd)]
    UrlDecoding(#[source] serde_urlencoded::de::Error, Box<Organization>),
    #[error("no grants found in Credential Offer")]
    #[category(critical)]
    MissingGrants(Box<Organization>),
    #[error("no Authorization Code found in Credential Offer")]
    #[category(critical)]
    MissingAuthorizationCode(Box<Organization>),
    #[error("unexpected scheme: expected '{OPENID4VCI_CREDENTIAL_OFFER_URL_SCHEME}', found '{0}'")]
    #[category(critical)]
    UnexpectedScheme(String, Box<Organization>),
}

/// Represents a credential offer in flight: token exchange has completed and we hold the
/// access_token + c_nonce, but the credential has not yet been requested. The user must
/// supply their PIN via `accept_credential_offer_issuance` to finish: the wallet then asks
/// the WP to generate a holder key, signs the proof JWT via WP instruction, fetches the
/// credential, and stores it. Using a WP-managed key allows later VP signing.
#[derive(Debug)]
pub struct PendingCredentialOffer {
    pub issuer_base: String,
    pub credential_endpoint: String,
    pub credential_config_id: String,
    pub access_token: String,
    pub c_nonce: String,
    /// Optional dedicated nonce endpoint (per newer OID4VCI drafts). When set,
    /// the wallet must fetch a fresh c_nonce from here right before signing the
    /// PoP JWT — the c_nonce on the token response is unreliable.
    pub nonce_endpoint: Option<String>,
}

// This method requires the caller to be aware which flow it is in: ordinary disclosure
// (in which case it should call accept_disclosure()), or disclosure based issuance.
// Calling this method in a non-disclosure based issuance setting will result in an error.
// Alternatively, we could have made accept_disclosure() return an enum, containing either
// the redirect URI (in case of ordinary disclosure), or a `Vec<Attestation>`.
// However, the `flutter_api` already knows which flow it is in anyway, because it displays
// different things to the user in each flow. So keeping this a distinct method is more
// pragmatic.
impl<CR, UR, S, AKH, APC, OC, IS, DCC, CPC, SLC> Wallet<CR, UR, S, AKH, APC, OC, IS, DCC, CPC, SLC>
where
    CR: Repository<Arc<WalletConfiguration>>,
    UR: UpdateableRepository<VersionState, TlsPinningConfig, Error = UpdatePolicyError>,
    S: Storage,
    AKH: AttestedKeyHolder,
    APC: AccountProviderClient,
    OC: OidcClient,
    IS: Openid4vcIssuanceSession,
    DCC: DisclosureClient,
{
    #[instrument(skip_all)]
    #[sentry_capture_error]
    pub async fn continue_disclosure_based_issuance(
        &mut self,
        selected_indices: &[usize],
        pin: String,
    ) -> Result<Vec<AttestationPresentation>, DisclosureBasedIssuanceError> {
        info!("Continuing disclosure based issuance");

        let attested_key_and_registration_data = self.check_accept_disclosure_preconditions().await?;

        info!("Checking if a disclosure session is present");
        let Some(Session::Disclosure(session)) = self.session.take() else {
            return Err(DisclosureBasedIssuanceError::Disclosure(DisclosureError::SessionState));
        };

        let organization = session
            .protocol_state
            .verifier_certificate()
            .registration()
            .organization
            .clone();

        let redirect_uri = match self
            .perform_disclosure(
                session,
                selected_indices,
                pin,
                RedirectUriPurpose::Issuance,
                attested_key_and_registration_data,
            )
            .await
        {
            Ok(Some(redirect_uri)) if redirect_uri.scheme() == OPENID4VCI_CREDENTIAL_OFFER_URL_SCHEME => redirect_uri,

            Ok(Some(redirect_uri)) => Err(DisclosureBasedIssuanceError::UnexpectedScheme(
                redirect_uri.scheme().to_string(),
                organization.clone(),
            ))?,

            Ok(None) => Err(DisclosureBasedIssuanceError::MissingRedirectUri(organization.clone()))?,

            // If the issuer has no attestations to issue, return an empty Vec.
            Err(DisclosureError::VpClient(VpClientError::Request(VpMessageClientError::AuthPostResponse(err))))
                if err.error_response.error == PostAuthResponseErrorCode::NoIssuableAttestations =>
            {
                return Ok(vec![]);
            }

            Err(err) => Err(err)?,
        };

        let query = redirect_uri
            .query()
            .ok_or(DisclosureBasedIssuanceError::MissingRedirectUriQuery(
                organization.clone(),
            ))?;

        let CredentialOfferContainer { credential_offer } = serde_urlencoded::from_str(query)
            .map_err(|e| DisclosureBasedIssuanceError::UrlDecoding(e, organization.clone()))?;

        let token_request = TokenRequest {
            grant_type: TokenRequestGrantType::PreAuthorizedCode {
                pre_authorized_code: credential_offer
                    .grants
                    .ok_or(DisclosureBasedIssuanceError::MissingGrants(organization.clone()))?
                    .authorization_code()
                    .ok_or(DisclosureBasedIssuanceError::MissingAuthorizationCode(organization))?,
            },
            code_verifier: None,
            client_id: Some(NL_WALLET_CLIENT_ID.to_string()),
            redirect_uri: None,
        };

        let previews = self
            .issuance_fetch_previews(
                token_request,
                credential_offer.credential_issuer,
                &self.config_repository.get().issuer_trust_anchors(),
                None, // we're not doing PID issuance
            )
            .await?;

        Ok(previews)
    }

    /// Start issuance directly from a credential offer URI (e.g. `openid-credential-offer://...`).
    /// Used when the wallet scans a QR code from an external issuer (e.g. ITB test bed).
    /// This bypasses the standard issuance_session flow which has strict metadata requirements
    /// that third-party issuers like ITB don't satisfy.
    #[cfg(feature = "allow_insecure_url")]
    #[instrument(skip_all)]
    #[sentry_capture_error]
    pub async fn start_credential_offer_issuance(
        &mut self,
        uri: &str,
    ) -> Result<Vec<AttestationPresentation>, DisclosureBasedIssuanceError> {
        use openid4vc::credential::CredentialOffer;

        info!("Starting credential offer issuance from URI");

        // ── B1: Parse credential offer ──────────────────────────────────────
        let url = url::Url::parse(uri).map_err(|_| {
            DisclosureBasedIssuanceError::MissingRedirectUriQuery(Box::new(Organization::default()))
        })?;
        let query = url.query().unwrap_or_default();
        let full_query = if query.is_empty() {
            url.as_str()
                .strip_prefix("openid-credential-offer://?")
                .unwrap_or(query)
        } else {
            query
        };

        let params: std::collections::HashMap<String, String> =
            serde_urlencoded::from_str(full_query).unwrap_or_default();

        let http_client = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .build()
            .expect("failed to build HTTP client");

        let credential_offer: CredentialOffer = if let Some(offer_uri) = params.get("credential_offer_uri") {
            info!("Fetching credential offer from URI: {}", offer_uri);
            http_client
                .get(offer_uri)
                .send()
                .await
                .map_err(|_| DisclosureBasedIssuanceError::MissingRedirectUri(Box::new(Organization::default())))?
                .json()
                .await
                .map_err(|_| DisclosureBasedIssuanceError::MissingRedirectUri(Box::new(Organization::default())))?
        } else {
            let container: CredentialOfferContainer = serde_urlencoded::from_str(full_query)
                .map_err(|e| DisclosureBasedIssuanceError::UrlDecoding(e, Box::new(Organization::default())))?;
            container.credential_offer
        };

        let grants = credential_offer
            .grants
            .ok_or(DisclosureBasedIssuanceError::MissingGrants(Box::new(Organization::default())))?;

        // ── B2: Discover issuer metadata ────────────────────────────────────
        let issuer_base = credential_offer.credential_issuer.as_ref().trim_end_matches('/');

        let metadata_url = format!("{}/.well-known/openid-credential-issuer", issuer_base);
        info!("Fetching issuer metadata from: {}", metadata_url);
        let metadata: serde_json::Value = http_client
            .get(&metadata_url)
            .send()
            .await
            .map_err(|e| {
                tracing::warn!("Failed to fetch issuer metadata: {e}");
                DisclosureBasedIssuanceError::MissingRedirectUri(Box::new(Organization::default()))
            })?
            .json()
            .await
            .map_err(|_| DisclosureBasedIssuanceError::MissingRedirectUri(Box::new(Organization::default())))?;

        let credential_endpoint = metadata["credential_endpoint"]
            .as_str()
            .map(String::from)
            .unwrap_or_else(|| format!("{}/credential", issuer_base));

        let nonce_endpoint = metadata["nonce_endpoint"].as_str().map(String::from);

        let auth_server = metadata["authorization_servers"]
            .as_array()
            .and_then(|s| s.first())
            .and_then(|s| s.as_str())
            .unwrap_or(issuer_base);

        let oauth_url = format!("{}/.well-known/oauth-authorization-server", auth_server);
        info!("Fetching OAuth metadata from: {}", oauth_url);
        let oauth_meta: serde_json::Value = match http_client.get(&oauth_url).send().await {
            Ok(resp) => resp.json().await.unwrap_or_default(),
            Err(_) => serde_json::Value::Null,
        };
        let token_endpoint = oauth_meta["token_endpoint"]
            .as_str()
            .map(String::from)
            .unwrap_or_else(|| format!("{}/token", auth_server));
        let par_endpoint = oauth_meta["pushed_authorization_request_endpoint"].as_str().map(String::from);
        let authorize_endpoint = oauth_meta["authorization_endpoint"]
            .as_str()
            .map(String::from)
            .unwrap_or_else(|| format!("{}/authorize", auth_server));
        let par_required = oauth_meta["require_pushed_authorization_requests"]
            .as_bool()
            .unwrap_or(false);
        info!(
            "Token endpoint: {}, Credential endpoint: {}, Authorize: {}, PAR: {:?} (required={})",
            token_endpoint, credential_endpoint, authorize_endpoint, par_endpoint, par_required
        );

        let credential_config_id_for_scope = credential_offer
            .credential_configuration_ids
            .first()
            .cloned()
            .unwrap_or_default();

        // ── B3: Build the token request based on grant type ────────────────
        let token_request = match &grants {
            openid4vc::credential::Grants::PreAuthorizedCode { pre_authorized_code }
            | openid4vc::credential::Grants::Both { pre_authorized_code, .. } => TokenRequest {
                grant_type: TokenRequestGrantType::PreAuthorizedCode {
                    pre_authorized_code: pre_authorized_code.pre_authorized_code.clone(),
                },
                code_verifier: None,
                client_id: Some(NL_WALLET_CLIENT_ID.to_string()),
                redirect_uri: None,
            },
            openid4vc::credential::Grants::AuthorizationCode { authorization_code } => {
                use base64::Engine;
                use base64::engine::general_purpose::URL_SAFE_NO_PAD;

                let issuer_state = authorization_code.issuer_state.clone();
                let scope = credential_config_id_for_scope.clone();
                // PKCE: 64-char URL-safe ASCII verifier; SHA-256 → base64url challenge.
                let code_verifier = crypto::utils::random_string(64);
                let code_challenge = URL_SAFE_NO_PAD.encode(crypto::utils::sha256(code_verifier.as_bytes()));
                let state = crypto::utils::random_string(32);
                // The test bed echoes our scheme back in the Location header — anything
                // resolvable as a URL works since the wallet captures the 302 directly.
                let redirect_uri = "openid-credential-offer://wallet/cb".to_string();

                // PAR (Pushed Authorization Request) — required by ITB.
                let mut form: Vec<(&str, String)> = vec![
                    ("response_type", "code".to_string()),
                    ("client_id", NL_WALLET_CLIENT_ID.to_string()),
                    ("redirect_uri", redirect_uri.clone()),
                    ("scope", scope.clone()),
                    ("code_challenge", code_challenge),
                    ("code_challenge_method", "S256".to_string()),
                    ("state", state.clone()),
                ];
                if let Some(s) = issuer_state.as_ref() {
                    form.push(("issuer_state", s.clone()));
                }

                let request_uri = if let Some(par_url) = par_endpoint.as_ref() {
                    info!("POST PAR endpoint: {}", par_url);
                    let par_resp: serde_json::Value = http_client
                        .post(par_url)
                        .form(&form)
                        .send()
                        .await
                        .map_err(|e| {
                            tracing::warn!("PAR request failed: {e}");
                            DisclosureBasedIssuanceError::MissingRedirectUri(Box::new(Organization::default()))
                        })?
                        .json()
                        .await
                        .map_err(|_| {
                            DisclosureBasedIssuanceError::MissingRedirectUri(Box::new(Organization::default()))
                        })?;
                    let req_uri = par_resp["request_uri"]
                        .as_str()
                        .ok_or_else(|| {
                            tracing::warn!("PAR response missing request_uri: {par_resp}");
                            DisclosureBasedIssuanceError::MissingRedirectUri(Box::new(Organization::default()))
                        })?
                        .to_string();
                    info!("PAR returned request_uri: {}", req_uri);
                    Some(req_uri)
                } else if par_required {
                    tracing::warn!("Issuer requires PAR but no pushed_authorization_request_endpoint in metadata");
                    return Err(DisclosureBasedIssuanceError::MissingRedirectUri(Box::new(
                        Organization::default(),
                    )));
                } else {
                    None
                };

                // Build /authorize URL (with request_uri if PAR was used, otherwise inline params).
                let authorize_url = {
                    let mut url = url::Url::parse(&authorize_endpoint).map_err(|_| {
                        DisclosureBasedIssuanceError::MissingRedirectUri(Box::new(Organization::default()))
                    })?;
                    {
                        let mut q = url.query_pairs_mut();
                        if let Some(req_uri) = request_uri.as_ref() {
                            q.append_pair("client_id", NL_WALLET_CLIENT_ID);
                            q.append_pair("request_uri", req_uri);
                        } else {
                            for (k, v) in &form {
                                q.append_pair(k, v);
                            }
                        }
                    }
                    url.to_string()
                };

                // Need a client that does NOT follow redirects so we can read the Location header.
                let no_redirect_client = reqwest::Client::builder()
                    .danger_accept_invalid_certs(true)
                    .redirect(reqwest::redirect::Policy::none())
                    .build()
                    .expect("failed to build no-redirect HTTP client");

                info!("GET /authorize: {}", authorize_url);
                let auth_resp = no_redirect_client.get(&authorize_url).send().await.map_err(|e| {
                    tracing::warn!("/authorize request failed: {e}");
                    DisclosureBasedIssuanceError::MissingRedirectUri(Box::new(Organization::default()))
                })?;

                let status = auth_resp.status();
                let location = auth_resp
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .map(String::from);
                info!("/authorize → status={} location={:?}", status, location);

                let location = location.ok_or_else(|| {
                    tracing::warn!("/authorize did not return a Location header (status {})", status);
                    DisclosureBasedIssuanceError::MissingRedirectUri(Box::new(Organization::default()))
                })?;

                // Extract `code` (or surface `error`) from the redirect URL's query.
                let parsed = url::Url::parse(&location).map_err(|_| {
                    tracing::warn!("/authorize Location not a valid URL: {location}");
                    DisclosureBasedIssuanceError::MissingRedirectUri(Box::new(Organization::default()))
                })?;
                let mut code: Option<String> = None;
                let mut err: Option<String> = None;
                let mut err_desc: Option<String> = None;
                for (k, v) in parsed.query_pairs() {
                    match k.as_ref() {
                        "code" => code = Some(v.into_owned()),
                        "error" => err = Some(v.into_owned()),
                        "error_description" => err_desc = Some(v.into_owned()),
                        _ => {}
                    }
                }
                if let Some(e) = err {
                    tracing::warn!("/authorize returned error '{}': {:?}", e, err_desc);
                    return Err(DisclosureBasedIssuanceError::MissingRedirectUri(Box::new(
                        Organization::default(),
                    )));
                }
                let code = code.ok_or_else(|| {
                    tracing::warn!("/authorize redirect missing `code` parameter: {location}");
                    DisclosureBasedIssuanceError::MissingRedirectUri(Box::new(Organization::default()))
                })?;
                info!("Auth code received (len={})", code.len());

                TokenRequest {
                    grant_type: TokenRequestGrantType::AuthorizationCode { code: code.into() },
                    code_verifier: Some(code_verifier),
                    client_id: Some(NL_WALLET_CLIENT_ID.to_string()),
                    redirect_uri: Some(redirect_uri.parse().map_err(|_| {
                        DisclosureBasedIssuanceError::MissingRedirectUri(Box::new(Organization::default()))
                    })?),
                }
            }
        };

        // ── B4: Token exchange ──────────────────────────────────────────────
        let token_body = serde_urlencoded::to_string(&token_request)
            .map_err(|_| DisclosureBasedIssuanceError::MissingRedirectUri(Box::new(Organization::default())))?;

        let token_resp: serde_json::Value = http_client
            .post(&token_endpoint)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(token_body)
            .send()
            .await
            .map_err(|e| {
                tracing::warn!("Token exchange failed: {e}");
                DisclosureBasedIssuanceError::MissingRedirectUri(Box::new(Organization::default()))
            })?
            .json()
            .await
            .map_err(|_| DisclosureBasedIssuanceError::MissingRedirectUri(Box::new(Organization::default())))?;

        let access_token = token_resp["access_token"]
            .as_str()
            .ok_or_else(|| DisclosureBasedIssuanceError::MissingRedirectUri(Box::new(Organization::default())))?
            .to_string();
        let c_nonce = token_resp["c_nonce"].as_str().unwrap_or("").to_string();
        info!("Token exchange succeeded, c_nonce: '{}'", c_nonce);

        let credential_config_id = credential_config_id_for_scope.clone();

        // Save state and stop here. The user must confirm + supply their PIN, after which
        // `accept_credential_offer_issuance` will use a WP-managed key to sign the proof JWT
        // (so the credential can later be presented via VP, which signs via WP instructions).
        info!(
            "Token exchange complete; awaiting user PIN. issuer={} credential_config_id={}",
            issuer_base, credential_config_id
        );
        self.pending_credential_offer = Some(PendingCredentialOffer {
            issuer_base: issuer_base.to_string(),
            credential_endpoint,
            credential_config_id,
            access_token,
            c_nonce,
            nonce_endpoint,
        });

        // No preview available yet (the credential has not been requested). Return an empty Vec;
        // the BLoC interprets this as "credential offer pending — request PIN to continue".
        Ok(Vec::new())
    }

    /// Accept the pending credential offer using the wallet PIN: ask the WP to generate a
    /// holder key and sign an OID4VCI proof JWT with it, fetch the credential, parse and
    /// store it under the WP-managed key identifier so it can later be presented via VP.
    #[cfg(feature = "allow_insecure_url")]
    #[instrument(skip_all)]
    #[sentry_capture_error]
    pub async fn accept_credential_offer_issuance(
        &mut self,
        pin: String,
    ) -> Result<Vec<AttestationPresentation>, DisclosureBasedIssuanceError>
    where
        APC: AccountProviderClient,
    {
        use std::num::NonZeroUsize;

        use jwt::nonce::Nonce;
        use wscd::wscd::IssuanceWscd;

        info!("Accepting credential offer issuance");

        let Some(pending) = self.pending_credential_offer.take() else {
            info!("No pending credential offer to accept");
            return Ok(vec![]);
        };

        let attested_key_and_registration_data = self
            .check_accept_disclosure_preconditions()
            .await
            .map_err(DisclosureBasedIssuanceError::Disclosure)?;

        let remote_wscd = self
            .prepare_remote_wscd(pin, attested_key_and_registration_data)
            .await
            .map_err(DisclosureBasedIssuanceError::Disclosure)?;

        let http_client = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .build()
            .expect("failed to build HTTP client");

        // Helper: fetch a fresh c_nonce from the dedicated nonce endpoint when available
        // (newer OID4VCI drafts). The c_nonce on the token response is empty/deprecated
        // for many issuers — relying on it produces a "payload without nonce claim" error.
        let fetch_nonce = |seed: String| async {
            if let Some(url) = pending.nonce_endpoint.as_ref() {
                match http_client.post(url).send().await {
                    Ok(resp) => {
                        let body: serde_json::Value = resp.json().await.unwrap_or_default();
                        if let Some(n) = body.get("c_nonce").and_then(|v| v.as_str()) {
                            info!("Fetched c_nonce '{}' from nonce_endpoint", n);
                            return n.to_string();
                        }
                        tracing::warn!("nonce_endpoint response missing c_nonce: {body}");
                    }
                    Err(e) => tracing::warn!("nonce_endpoint fetch failed: {e}"),
                }
            }
            seed
        };

        // Try the credential request up to twice. If the issuer rejects with `invalid_nonce`
        // we re-sign the PoP with the fresh c_nonce returned in the error body.
        let mut current_nonce = fetch_nonce(pending.c_nonce.clone()).await;
        let mut last_result: Option<(String, String)> = None;
        for attempt in 0..2u8 {
            let issuance_result = remote_wscd
                .perform_issuance(
                    NonZeroUsize::new(1).unwrap(),
                    pending.issuer_base.clone(),
                    Some(Nonce::from(current_nonce.clone())),
                    false,
                )
                .await
                .map_err(|e| {
                    tracing::warn!("WP perform_issuance failed: {e}");
                    DisclosureBasedIssuanceError::MissingRedirectUri(Box::new(Organization::default()))
                })?;

            let key_id = issuance_result.key_identifiers.first().clone();
            let proof_jwt = issuance_result.pops.first().serialization().to_string();
            info!(
                "Attempt {}: WP issued holder key '{}'; signed OID4VCI proof JWT (len={})",
                attempt + 1,
                key_id,
                proof_jwt.len()
            );

            let cred_request = serde_json::json!({
                "credential_configuration_id": pending.credential_config_id,
                "proofs": { "jwt": [proof_jwt] }
            });

            info!("Posting credential request to {}", pending.credential_endpoint);
            let resp = http_client
                .post(&pending.credential_endpoint)
                .header("Authorization", format!("Bearer {}", pending.access_token))
                .json(&cred_request)
                .send()
                .await
                .map_err(|e| {
                    tracing::warn!("Credential request failed: {e}");
                    DisclosureBasedIssuanceError::MissingRedirectUri(Box::new(Organization::default()))
                })?;

            let body = resp.text().await.map_err(|_| {
                DisclosureBasedIssuanceError::MissingRedirectUri(Box::new(Organization::default()))
            })?;
            info!(
                "Credential response (attempt {}): {}",
                attempt + 1,
                &body[..body.len().min(500)]
            );

            // On invalid_nonce, extract the fresh c_nonce and retry once.
            let parsed: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
            if parsed.get("error").and_then(|e| e.as_str()) == Some("invalid_nonce") {
                if let Some(new_nonce) = parsed.get("c_nonce").and_then(|n| n.as_str()) {
                    info!("invalid_nonce — retrying with fresh c_nonce '{}'", new_nonce);
                    current_nonce = new_nonce.to_string();
                    last_result = Some((key_id, body));
                    continue;
                }
            }
            last_result = Some((key_id, body));
            break;
        }
        let (key_identifier, cred_resp_text) =
            last_result.expect("the loop body must populate last_result before exiting");

        let cred_json: serde_json::Value = serde_json::from_str(&cred_resp_text).unwrap_or_default();
        let credential_str = cred_json
            .get("credentials")
            .and_then(|c| c.as_array())
            .and_then(|arr| arr.first())
            .and_then(|c| c.get("credential").and_then(|v| v.as_str()))
            .or_else(|| cred_json.get("credential").and_then(|v| v.as_str()));

        let Some(credential_str) = credential_str else {
            tracing::warn!("No credential field in response, returning empty");
            return Ok(vec![]);
        };

        // SD-JWT credentials always contain `~` (separator between issuer-signed JWT and
        // disclosures); mdoc credentials are base64url-encoded CBOR with no `~`.
        if !credential_str.contains('~') {
            return self
                .store_external_mdoc_credential(credential_str, &key_identifier)
                .await;
        }

        // Some external issuers (e.g. ITB VCI-001 jwk variant) sign the SD-JWT with a `jwk`
        // header and no `x5c` chain, but the wallet's storage type bakes in `HeaderWithX5c`.
        // Splice a hardcoded synthetic self-signed cert into the header so parsing succeeds.
        // (Signature verification is skipped via `dangerous_parse_unverified` anyway.)
        let credential_for_parse = ensure_sd_jwt_x5c(credential_str);
        let sd_jwt_obj = match sd_jwt::sd_jwt::VerifiedSdJwt::dangerous_parse_unverified(&credential_for_parse) {
            Ok(jwt) => jwt,
            Err(e) => {
                tracing::warn!("Failed to parse SD-JWT credential: {e}");
                return Ok(vec![]);
            }
        };

        let vct = sd_jwt_obj.claims().vct.clone();
        info!("SD-JWT vct: {}", vct);

        // Resolve disclosed claims (substitutes `_sd` digests with disclosure values). The
        // resulting `claims` map drives both the type metadata and the AttestationPresentation,
        // so we use ONE source for both — keeping them in sync prevents the
        // `AttributesNotProcessedByClaim` error in the storage→display path.
        let decoded = match sd_jwt_obj.decoded_claims() {
            Ok(d) => d,
            Err(e) => {
                tracing::warn!("Failed to decode SD-JWT claims: {e}");
                return Ok(vec![]);
            }
        };

        let skip_fields: std::collections::HashSet<&str> = [
            "iss", "iat", "exp", "nbf", "cnf", "vct", "vct#integrity",
            "_sd", "_sd_alg", "attestation_qualification", "status", "sub",
        ]
        .into_iter()
        .collect();

        let mut claim_entries = Vec::new();
        let mut schema_props = serde_json::Map::new();
        for std_field in ["vct", "iss"] {
            schema_props.insert(std_field.to_string(), serde_json::json!({"type": "string"}));
        }
        for std_field in ["iat", "exp", "nbf"] {
            schema_props.insert(std_field.to_string(), serde_json::json!({"type": "number"}));
        }
        for (name, _) in &decoded.claims {
            let key = name.as_str();
            if skip_fields.contains(key) {
                continue;
            }
            claim_entries.push(serde_json::json!({
                "path": [key],
                "display": [{"lang": "en-US", "label": key}],
                "sd": "always"
            }));
            schema_props.insert(key.to_string(), serde_json::json!({"type": "string"}));
        }

        let metadata_json = serde_json::json!({
            "vct": vct,
            "display": [{"lang": "en-US", "name": &vct}],
            "claims": claim_entries,
            "schema": {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": schema_props,
            }
        });

        let metadata_bytes = serde_json::to_vec(&metadata_json).unwrap();
        let metadata_integrity = ssri::Integrity::from(&metadata_bytes);

        let metadata_documents = sd_jwt_vc_metadata::TypeMetadataDocuments::new(
            vec![metadata_bytes].try_into().unwrap(),
        );
        let (normalized_metadata, sorted_metadata) = match metadata_documents.into_normalized(&vct) {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!("Failed to normalize metadata: {e}");
                return Ok(vec![]);
            }
        };
        let verified_metadata = match sorted_metadata.into_verified(metadata_integrity) {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!("Failed to verify metadata: {e}");
                return Ok(vec![]);
            }
        };

        // Build Attributes from the SAME decoded claims used for the metadata. Coerce
        // every value to text since our minimal schema declares everything as `"string"`.
        let mut attr_map = indexmap::IndexMap::new();
        for (name, value) in &decoded.claims {
            let key = name.as_str();
            if skip_fields.contains(key) {
                continue;
            }
            let value_json = serde_json::to_value(value).unwrap_or(serde_json::Value::Null);
            let text = match &value_json {
                serde_json::Value::String(s) => s.clone(),
                serde_json::Value::Bool(b) => b.to_string(),
                serde_json::Value::Number(n) => n.to_string(),
                serde_json::Value::Null => String::new(),
                _ => value_json.to_string(),
            };
            attr_map.insert(
                key.to_string(),
                attestation_data::attributes::Attribute::Single(
                    attestation_data::attributes::AttributeValue::Text(text),
                ),
            );
        }
        let attributes: attestation_data::attributes::Attributes = attr_map.into();

        let iss = sd_jwt_obj.claims().iss.to_string();
        let organization = Box::new(Organization {
            display_name: vec![("en", iss.as_str())].into(),
            legal_name: vec![("en", iss.as_str())].into(),
            ..Organization::default()
        });

        let validity = crate::attestation::AttestationValidity {
            revocation_status: None,
            validity_window: attestation_data::validity::ValidityWindow {
                valid_until: None,
                valid_from: None,
            },
        };

        let config = self.config_repository.get();
        let presentation = match crate::attestation::AttestationPresentation::create_from_attributes(
            crate::attestation::AttestationIdentity::Ephemeral,
            normalized_metadata,
            organization,
            validity,
            &attributes,
            &config.pid_attributes,
        ) {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!("Failed to create attestation presentation: {e}");
                return Ok(vec![]);
            }
        };

        // Wrap the SD-JWT into IssuedCredential with the WP-managed key identifier
        // so the wallet can later sign key-binding JWTs via WP instructions during VP.
        let issued_credential = openid4vc::issuance_session::IssuedCredential::SdJwt {
            key_identifier,
            sd_jwt: sd_jwt_obj,
        };
        let copies = openid4vc::issuance_session::IssuedCredentialCopies::new_single(issued_credential);
        let cred_with_meta = openid4vc::issuance_session::CredentialWithMetadata::new(
            copies,
            vct,
            None,
            None,
            std::iter::empty::<String>(),
            verified_metadata,
        );

        info!("Storing externally-issued credential (with WP-managed key) in database");
        if let Err(e) = self
            .storage
            .write()
            .await
            .insert_credentials(chrono::Utc::now(), vec![(cred_with_meta, presentation.clone())])
            .await
        {
            tracing::warn!("Failed to store credential: {e}");
            return Ok(vec![]);
        }

        info!("Credential stored, emitting attestation update");
        let _ = self.emit_attestations().await;

        Ok(vec![presentation])
    }

    /// Parse an mdoc credential string from an external issuer (base64url-encoded
    /// CBOR `IssuerSigned`), wrap it as an `Mdoc` bound to the WP-managed key, build
    /// minimal type metadata + presentation from the namespaces, and store it.
    #[cfg(feature = "allow_insecure_url")]
    async fn store_external_mdoc_credential(
        &mut self,
        credential_str: &str,
        key_identifier: &str,
    ) -> Result<Vec<AttestationPresentation>, DisclosureBasedIssuanceError> {
        use base64::Engine;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;

        // 1. Decode + CBOR-parse → IssuerSigned.
        let cbor_bytes = match URL_SAFE_NO_PAD.decode(credential_str) {
            Ok(b) => b,
            Err(e) => {
                tracing::warn!("mdoc credential is not URL-safe base64: {e}");
                return Ok(vec![]);
            }
        };
        let issuer_signed: mdoc::IssuerSigned =
            match mdoc::utils::serialization::cbor_deserialize(cbor_bytes.as_slice()) {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!("mdoc credential CBOR deserialize failed: {e}");
                    return Ok(vec![]);
                }
            };

        // 2. Wrap into Mdoc bound to the WP-managed holder key (skip x5c chain validation).
        //    Parse the MSO once upfront so we can read doc_type + issuer_uri without
        //    consuming the Mdoc (which we still need for storage).
        let mso = match issuer_signed.issuer_auth.dangerous_parse_unverified() {
            Ok(mdoc::utils::serialization::TaggedBytes(m)) => m,
            Err(e) => {
                tracing::warn!("mdoc MSO COSE parse failed: {e}");
                return Ok(vec![]);
            }
        };
        let doc_type = mso.doc_type.clone();
        let mso_issuer_uri = mso.issuer_uri.clone();
        let mdoc_obj = match mdoc::holder::Mdoc::dangerous_parse_unverified(issuer_signed, key_identifier.to_string()) {
            Ok(m) => m,
            Err(e) => {
                tracing::warn!("Mdoc::dangerous_parse_unverified failed: {e}");
                return Ok(vec![]);
            }
        };
        info!("mdoc doc_type: {}", doc_type);

        // The metadata vct must match the namespace key after the from_mdoc_attributes
        // conversion strips `:mso_mdoc`. Pre-strip ourselves so they line up.
        let vct = doc_type.replace(":mso_mdoc", "");

        // 3. Enumerate the attributes per namespace from the IssuerSigned, so we can build
        //    type metadata that contains exactly the claims the credential carries.
        let entries_by_ns: indexmap::IndexMap<_, Vec<mdoc::Entry>> =
            mdoc_obj.issuer_signed().clone().into_entries_by_namespace();
        info!(
            "mdoc namespaces: {:?}, total entries: {}",
            entries_by_ns.keys().collect::<Vec<_>>(),
            entries_by_ns.values().map(Vec::len).sum::<usize>()
        );

        let mut claim_entries = Vec::new();
        let mut schema_props = serde_json::Map::new();
        for (ns, entries) in &entries_by_ns {
            // Compute the JSON path relative to the metadata root: namespaces equal to
            // the vct (after :mso_mdoc-stripping) live at the top level; nested namespaces
            // (`<vct>.<sub>`) introduce one path segment per dot-suffix.
            let stripped_ns = ns.replace(":mso_mdoc", "");
            let nested_path: Vec<String> = if stripped_ns == vct {
                Vec::new()
            } else if let Some(suffix) = stripped_ns.strip_prefix(&format!("{vct}.")) {
                suffix.split('.').map(String::from).collect()
            } else {
                tracing::warn!(
                    "mdoc namespace '{}' does not match vct prefix '{}'; dropping its entries from metadata",
                    ns,
                    vct
                );
                continue;
            };

            for entry in entries {
                let mut path: Vec<String> = nested_path.clone();
                path.push(entry.name.clone());
                claim_entries.push(serde_json::json!({
                    "path": path,
                    "display": [{"lang": "en-US", "label": entry.name}],
                }));
                // Build nested schema properties to mirror the path.
                let mut leaf = &mut schema_props;
                for segment in &nested_path {
                    let entry =
                        leaf.entry(segment.clone()).or_insert_with(|| {
                            serde_json::json!({"type": "object", "properties": {}})
                        });
                    leaf = entry["properties"].as_object_mut().unwrap();
                }
                // Map the actual CBOR value type to a JSON-schema type so the
                // attribute conversion in `create_from_attributes` succeeds.
                // (PID examples: `age_over_18: true` → boolean, `birth_date: "2005-07-01"`
                // → string with format=date when tagged.)
                let schema_for_value = match &entry.value {
                    ciborium::Value::Bool(_) => serde_json::json!({"type": "boolean"}),
                    ciborium::Value::Integer(_) => serde_json::json!({"type": "integer"}),
                    ciborium::Value::Float(_) => serde_json::json!({"type": "number"}),
                    ciborium::Value::Tag(1004, _) => serde_json::json!({"type": "string", "format": "date"}),
                    ciborium::Value::Tag(0, _) => serde_json::json!({"type": "string"}),
                    ciborium::Value::Bytes(_) => serde_json::json!({"type": "string"}),
                    ciborium::Value::Text(_) => serde_json::json!({"type": "string"}),
                    ciborium::Value::Null => serde_json::json!({"type": "null"}),
                    ciborium::Value::Array(_) => serde_json::json!({"type": "array"}),
                    ciborium::Value::Map(_) => serde_json::json!({"type": "object"}),
                    _ => serde_json::json!({"type": "string"}),
                };
                leaf.insert(entry.name.clone(), schema_for_value);
            }
        }

        let metadata_json = serde_json::json!({
            "vct": vct,
            "display": [{"lang": "en-US", "name": &vct}],
            "claims": claim_entries,
            "schema": {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": schema_props,
            }
        });

        let metadata_bytes = serde_json::to_vec(&metadata_json).unwrap();
        let metadata_integrity = ssri::Integrity::from(&metadata_bytes);

        let metadata_documents = sd_jwt_vc_metadata::TypeMetadataDocuments::new(
            vec![metadata_bytes].try_into().unwrap(),
        );
        let (normalized_metadata, sorted_metadata) = match metadata_documents.into_normalized(&vct) {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!("Failed to normalize mdoc metadata: {e}");
                return Ok(vec![]);
            }
        };
        let verified_metadata = match sorted_metadata.into_verified(metadata_integrity) {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!("Failed to verify mdoc metadata: {e}");
                return Ok(vec![]);
            }
        };

        // 4. Issuer organization fallback. External mdocs usually don't carry the
        //    nl-wallet `IssuerRegistration` extension; the MSO's `issuer_uri` is the
        //    best display fallback we have.
        let iss_text: String = mso_issuer_uri
            .as_ref()
            .map(ToString::to_string)
            .unwrap_or_else(|| "External Issuer".to_string());
        let organization = Box::new(Organization {
            display_name: vec![("en", iss_text.as_str())].into(),
            legal_name: vec![("en", iss_text.as_str())].into(),
            ..Organization::default()
        });

        let validity = crate::attestation::AttestationValidity {
            revocation_status: None,
            validity_window: attestation_data::validity::ValidityWindow {
                valid_until: None,
                valid_from: None,
            },
        };

        let config = self.config_repository.get();
        let presentation = match crate::attestation::AttestationPresentation::create_from_mdoc(
            crate::attestation::AttestationIdentity::Ephemeral,
            normalized_metadata,
            organization,
            validity,
            entries_by_ns,
            &config.pid_attributes,
        ) {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!("Failed to create mdoc attestation presentation: {e}");
                return Ok(vec![]);
            }
        };

        let issued_credential = openid4vc::issuance_session::IssuedCredential::MsoMdoc { mdoc: mdoc_obj };
        let copies = openid4vc::issuance_session::IssuedCredentialCopies::new_single(issued_credential);
        let cred_with_meta = openid4vc::issuance_session::CredentialWithMetadata::new(
            copies,
            doc_type,
            None,
            None,
            std::iter::empty::<String>(),
            verified_metadata,
        );

        info!("Storing externally-issued mdoc credential (with WP-managed key) in database");
        if let Err(e) = self
            .storage
            .write()
            .await
            .insert_credentials(chrono::Utc::now(), vec![(cred_with_meta, presentation.clone())])
            .await
        {
            tracing::warn!("Failed to store mdoc credential: {e}");
            return Ok(vec![]);
        }

        info!("mdoc credential stored, emitting attestation update");
        let _ = self.emit_attestations().await;

        Ok(vec![presentation])
    }

    /// Discard the most-recently-fetched credential offer without storing it.
    #[cfg(feature = "allow_insecure_url")]
    #[instrument(skip_all)]
    pub async fn reject_credential_offer_issuance(&mut self) {
        if self.pending_credential_offer.take().is_some() {
            info!("Pending credential offer rejected by user");
        }
    }
}

/// Self-signed P-256 X.509 cert (DER, base64-encoded) used as a placeholder x5c entry when an
/// external issuer signs the SD-JWT with a `jwk` header instead of `x5c`. The wallet's storage
/// types require an `x5c` chain; we splice this in so parsing succeeds. Signature/chain
/// validation is skipped (`dangerous_parse_unverified`), so the cert just needs to be valid DER.
#[cfg(feature = "allow_insecure_url")]
const PLACEHOLDER_X5C_CERT_B64: &str = "MIIBlDCCATmgAwIBAgIUUY1bDOmxVxRkG/8tVAeba2iZkm8wCgYIKoZIzj0EAwIwHjEcMBoGA1UEAwwTRXh0ZXJuYWwgSldLIElzc3VlcjAgFw0yNjA1MDExMTQ5NDdaGA8yMDc2MDQxODExNDk0N1owHjEcMBoGA1UEAwwTRXh0ZXJuYWwgSldLIElzc3VlcjBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABHmaRtdOHimk56F9F6jwk6arLSca6nJm3zQuGkoMaH4X/pmPDQcAZOxnRSbTX3NSUSbyUqyLi2NghouaG+WOncyjUzBRMB0GA1UdDgQWBBQ+57ejV7L5YFmDPrK3yWD9SE8+6TAfBgNVHSMEGDAWgBQ+57ejV7L5YFmDPrK3yWD9SE8+6TAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0kAMEYCIQCnoWTW7a0Q3mMk2FmopG2sJ1inQubUuOIJGUxpDdPUTAIhAJ5/HITw/oS9OQtNHe1QCeYCg3DvRpT5YBFRGFPioGrx";

/// If the given SD-JWT credential string has no `x5c` in its header, splice in
/// [`PLACEHOLDER_X5C_CERT_B64`] so downstream parsing into `HeaderWithX5c` works.
/// Returns the original string if `x5c` is already present or if parsing the
/// header fails (in which case the caller's parse error will be more informative).
#[cfg(feature = "allow_insecure_url")]
fn ensure_sd_jwt_x5c(credential_str: &str) -> std::borrow::Cow<'_, str> {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    // SD-JWT layout: <jwt>~<disclosure>~<disclosure>~ ... — split off the JWT part.
    let (jwt_part, rest) = match credential_str.split_once('~') {
        Some(parts) => parts,
        None => (credential_str, ""),
    };

    let segments: Vec<&str> = jwt_part.split('.').collect();
    if segments.len() != 3 {
        return std::borrow::Cow::Borrowed(credential_str);
    }

    let header_bytes = match URL_SAFE_NO_PAD.decode(segments[0]) {
        Ok(b) => b,
        Err(_) => return std::borrow::Cow::Borrowed(credential_str),
    };
    let mut header_json: serde_json::Map<String, serde_json::Value> = match serde_json::from_slice(&header_bytes) {
        Ok(m) => m,
        Err(_) => return std::borrow::Cow::Borrowed(credential_str),
    };

    if header_json.contains_key("x5c") {
        return std::borrow::Cow::Borrowed(credential_str);
    }

    tracing::info!("SD-JWT header lacks x5c, splicing in placeholder cert");
    header_json.insert(
        "x5c".to_string(),
        serde_json::json!([PLACEHOLDER_X5C_CERT_B64]),
    );

    let new_header_bytes = match serde_json::to_vec(&header_json) {
        Ok(b) => b,
        Err(_) => return std::borrow::Cow::Borrowed(credential_str),
    };
    let new_header_b64 = URL_SAFE_NO_PAD.encode(&new_header_bytes);

    // Rebuild as `<new_header>.<payload>.<signature>~<rest>`. The signature won't match the
    // modified header — but we only ever call this through `dangerous_parse_unverified`.
    let mut out = format!("{}.{}.{}", new_header_b64, segments[1], segments[2]);
    if !rest.is_empty() {
        out.push('~');
        out.push_str(rest);
    } else if credential_str.ends_with('~') {
        out.push('~');
    }
    std::borrow::Cow::Owned(out)
}

#[cfg(test)]
mod tests {
    use assert_matches::assert_matches;
    use indexmap::IndexMap;
    use p256::ecdsa::SigningKey;
    use rand_core::OsRng;
    use rstest::rstest;
    use serial_test::serial;
    use utils::vec_nonempty;
    use uuid::Uuid;

    use attestation_data::auth::issuer_auth::IssuerRegistration;
    use attestation_data::auth::reader_auth::ReaderRegistration;
    use attestation_data::disclosure_type::DisclosureType;
    use attestation_data::validity::ValidityWindow;
    use attestation_data::verifier_certificate::VerifierCertificate;
    use attestation_data::x509::generate::mock::generate_reader_mock_with_registration;
    use crypto::mock_remote::MockRemoteEcdsaKey;
    use crypto::server_keys::generate::Ca;
    use dcql::CredentialFormat;
    use mdoc::holder::disclosure::PartialMdoc;
    use openid4vc::DisclosureErrorResponse;
    use openid4vc::Format;
    use openid4vc::PostAuthResponseErrorCode;
    use openid4vc::credential::CredentialOffer;
    use openid4vc::credential::CredentialOfferContainer;
    use openid4vc::credential::GrantPreAuthorizedCode;
    use openid4vc::credential::Grants;
    use openid4vc::credential::OPENID4VCI_CREDENTIAL_OFFER_URL_SCHEME;
    use openid4vc::disclosure_session;
    use openid4vc::disclosure_session::DataDisclosed;
    use openid4vc::disclosure_session::VpClientError;
    use openid4vc::disclosure_session::VpSessionError;
    use openid4vc::disclosure_session::mock::MockDisclosureSession;
    use openid4vc::mock::MockIssuanceSession;
    use openid4vc::verifier::DisclosureResultHandlerError;
    use openid4vc::verifier::PostAuthResponseError;
    use openid4vc::verifier::ToPostAuthResponseErrorCode;
    use utils::generator::mock::MockTimeGenerator;

    use crate::attestation::AttestationPresentation;
    use crate::storage::ChangePinData;
    use crate::storage::DisclosableAttestation;
    use crate::storage::PartialAttestation;
    use crate::storage::StoredAttestation;
    use crate::storage::StoredAttestationCopy;
    use crate::wallet::test::TestWalletMockStorage;
    use crate::wallet::test::create_example_pid_mdoc;

    use super::super::DisclosureBasedIssuanceError;
    use super::super::Session;
    use super::super::disclosure::DisclosureError;
    use super::super::disclosure::RedirectUriPurpose;
    use super::super::disclosure::WalletDisclosureSession;
    use super::super::test::WalletDeviceVendor;
    use super::super::test::create_example_pid_preview_data;
    use super::super::test::create_example_pid_sd_jwt;

    const PIN: &str = "051097";

    fn setup_wallet_disclosure_session(
        requested_format: CredentialFormat,
    ) -> WalletDisclosureSession<MockDisclosureSession> {
        let reader_ca = Ca::generate_reader_mock_ca().unwrap();
        let reader_key_pair =
            generate_reader_mock_with_registration(&reader_ca, ReaderRegistration::new_mock()).unwrap();
        let verifier_certificate = VerifierCertificate::try_new(reader_key_pair.into()).unwrap().unwrap();

        let mut disclosure_session = MockDisclosureSession::new();
        disclosure_session
            .expect_verifier_certificate()
            .return_const(verifier_certificate);

        let disclosable_attestation = match requested_format {
            CredentialFormat::MsoMdoc => {
                let ca = Ca::generate_issuer_mock_ca().unwrap();
                let mdoc_key = MockRemoteEcdsaKey::new("mdoc_key".to_string(), SigningKey::random(&mut OsRng));
                let partial_mdoc = Box::new(PartialMdoc::new_mock_with_ca_and_key(&ca, &mdoc_key));

                DisclosableAttestation::new(
                    Uuid::new_v4(),
                    PartialAttestation::MsoMdoc { partial_mdoc },
                    AttestationPresentation::new_mock(),
                )
            }
            CredentialFormat::SdJwt => {
                let (sd_jwt, _) = create_example_pid_sd_jwt();
                let unsigned_presentation = sd_jwt.into_presentation_builder().finish();

                DisclosableAttestation::new(
                    Uuid::new_v4(),
                    PartialAttestation::SdJwt {
                        key_identifier: "sd_jwt_key".to_string(),
                        sd_jwt: Box::new(unsigned_presentation),
                    },
                    AttestationPresentation::new_mock(),
                )
            }
        };

        WalletDisclosureSession::new_proposal(
            RedirectUriPurpose::Issuance,
            DisclosureType::Regular,
            IndexMap::from([("id".try_into().unwrap(), vec_nonempty![disclosable_attestation])]),
            disclosure_session,
        )
    }

    #[rstest]
    #[tokio::test]
    #[serial(MockIssuanceSession)]
    async fn test_wallet_accept_disclosure_based_issuance(
        #[values(CredentialFormat::MsoMdoc, CredentialFormat::SdJwt)] requested_format: CredentialFormat,
    ) {
        // Prepare a registered and unlocked wallet with an active disclosure session.
        let mut wallet = TestWalletMockStorage::new_registered_and_unlocked(WalletDeviceVendor::Apple).await;

        // Setup wallet disclosure state
        let credential_offer = serde_urlencoded::to_string(CredentialOfferContainer {
            credential_offer: CredentialOffer {
                credential_issuer: "https://issuer.example.com".parse().unwrap(),
                credential_configuration_ids: vec![],
                grants: Some(Grants::PreAuthorizedCode {
                    pre_authorized_code: GrantPreAuthorizedCode::new("123".to_string().into()),
                }),
            },
        })
        .unwrap();
        let credential_offer = format!("{OPENID4VCI_CREDENTIAL_OFFER_URL_SCHEME}://?{credential_offer}")
            .parse()
            .unwrap();

        let mut disclosure_session = setup_wallet_disclosure_session(requested_format);
        disclosure_session
            .protocol_state
            .expect_disclose()
            .return_once(|_| Ok(Some(credential_offer)));
        wallet.session = Some(Session::Disclosure(disclosure_session));

        // Setup wallet issuance state
        let credential_preview = create_example_pid_preview_data(&MockTimeGenerator::default(), Format::MsoMdoc);
        let start_context = MockIssuanceSession::start_context();
        start_context.expect().return_once(|| {
            let mut client = MockIssuanceSession::new();

            client
                .expect_normalized_credential_previews()
                .return_const(vec![credential_preview]);

            client.expect_issuer().return_const(IssuerRegistration::new_mock());

            Ok(client)
        });

        wallet
            .mut_storage()
            .expect_fetch_data::<ChangePinData>()
            .returning(|| Ok(None));

        wallet
            .mut_storage()
            .expect_increment_attestation_copies_usage_count()
            .times(1)
            .return_once(|_| Ok(()));

        wallet
            .mut_storage()
            .expect_log_disclosure_event()
            .times(1)
            .returning(|_, _, _, _, _| Ok(()));

        wallet
            .mut_storage()
            .expect_fetch_recent_wallet_events()
            .returning(move || Ok(vec![]));

        let (mdoc, metadata) = create_example_pid_mdoc();
        let stored_attestation_copy = StoredAttestationCopy::new(
            Uuid::new_v4(),
            Uuid::new_v4(),
            ValidityWindow::new_valid_mock(),
            StoredAttestation::MsoMdoc { mdoc },
            metadata,
            None,
        );

        let expectation_attestation_copy = stored_attestation_copy.clone();
        wallet
            .mut_storage()
            .expect_fetch_unique_attestations_by_types()
            .times(1)
            .returning(move |_| Ok(vec![expectation_attestation_copy.clone()]));

        // Accept disclosure based issuance
        let previews = wallet
            .continue_disclosure_based_issuance(&[0], PIN.to_owned())
            .await
            .expect("Accepting disclosure based issuance should not have resulted in an error");

        assert!(!previews.is_empty())
    }

    #[derive(thiserror::Error, Debug)]
    #[error("mock error")]
    pub struct MockError;

    impl ToPostAuthResponseErrorCode for MockError {
        fn to_error_code(&self) -> PostAuthResponseErrorCode {
            PostAuthResponseErrorCode::NoIssuableAttestations
        }
    }

    #[tokio::test]
    async fn test_wallet_accept_disclosure_based_issuance_no_attestations() {
        // Prepare a registered and unlocked wallet with an active disclosure session.
        let mut wallet = TestWalletMockStorage::new_registered_and_unlocked(WalletDeviceVendor::Apple).await;

        // Setup an disclosure based issuance session returning an error that means there are no attestations to offer.
        let mut disclosure_session = setup_wallet_disclosure_session(CredentialFormat::SdJwt);
        disclosure_session.protocol_state.expect_disclose().return_once(|_| {
            Err((
                Box::new(MockDisclosureSession::new()),
                disclosure_session::DisclosureError::new(
                    DataDisclosed::Disclosed,
                    VpSessionError::Client(VpClientError::Request(
                        DisclosureErrorResponse {
                            error_response: PostAuthResponseError::HandlingDisclosureResult(
                                DisclosureResultHandlerError::new(MockError),
                            )
                            .into(),
                            redirect_uri: None,
                        }
                        .into(),
                    )),
                ),
            ))
        });
        wallet.session = Some(Session::Disclosure(disclosure_session));

        wallet
            .mut_storage()
            .expect_fetch_data::<ChangePinData>()
            .returning(|| Ok(None));

        wallet
            .mut_storage()
            .expect_increment_attestation_copies_usage_count()
            .times(1)
            .return_once(|_| Ok(()));

        wallet
            .mut_storage()
            .expect_log_disclosure_event()
            .times(1)
            .returning(|_, _, _, _, _| Ok(()));

        wallet
            .mut_storage()
            .expect_fetch_recent_wallet_events()
            .returning(move || Ok(vec![]));

        let previews = wallet
            .continue_disclosure_based_issuance(&[0], PIN.to_owned())
            .await
            .expect("Accepting disclosure based issuance should not have resulted in an error");

        // By offering zero attestations to issue, the issuer says that it has no attestations to offer.
        assert!(previews.is_empty());
    }

    #[tokio::test]
    async fn test_wallet_accept_disclosure_based_issuance_error_wrong_redirect_uri_purpose() {
        // Prepare a registered and unlocked wallet with an active disclosure session.
        let mut wallet = TestWalletMockStorage::new_registered_and_unlocked(WalletDeviceVendor::Apple).await;

        let mut disclosure_session = setup_wallet_disclosure_session(CredentialFormat::SdJwt);
        disclosure_session.redirect_uri_purpose = RedirectUriPurpose::Browser;
        wallet.session = Some(Session::Disclosure(disclosure_session));

        let error = wallet
            .continue_disclosure_based_issuance(&[0], PIN.to_owned())
            .await
            .expect_err("Accepting disclosure based issuance should have resulted in an error");

        assert_matches!(
            error,
            DisclosureBasedIssuanceError::Disclosure(DisclosureError::UnexpectedRedirectUriPurpose {
                expected: RedirectUriPurpose::Browser,
                found: RedirectUriPurpose::Issuance,
            })
        );
    }
}
