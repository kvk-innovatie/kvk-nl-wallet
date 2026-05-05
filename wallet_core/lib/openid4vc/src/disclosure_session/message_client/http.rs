use futures::TryFutureExt;
use reqwest::ClientBuilder;
use reqwest::Method;
use reqwest::Response;
use reqwest::header::ACCEPT;
use serde::de::DeserializeOwned;

use http_utils::reqwest::client_builder_accept_json;
use http_utils::urls::BaseUrl;
use jwt::UnverifiedJwt;
use jwt::headers::HeaderWithX5c;

use crate::errors::AuthorizationErrorResponse;
use crate::errors::DisclosureErrorResponse;
use crate::errors::GetRequestErrorCode;
use crate::errors::PostAuthResponseErrorCode;
use crate::errors::VpAuthorizationErrorCode;
use crate::openid4vp::VpAuthorizationRequest;
use crate::openid4vp::VpResponse;
use crate::openid4vp::WalletRequest;
use crate::verifier::VpToken;

use super::APPLICATION_OAUTH_AUTHZ_REQ_JWT;
use super::VpMessageClient;
use super::VpMessageClientError;

#[derive(Debug, Clone)]
pub struct HttpVpMessageClient {
    http_client: reqwest::Client,
}

impl HttpVpMessageClient {
    pub fn new(client_builder: ClientBuilder) -> Result<Self, reqwest::Error> {
        let http_client = client_builder_accept_json(client_builder).build()?;

        let message_client = Self { http_client };

        Ok(message_client)
    }

    async fn get_body_from_response<T>(response: Response) -> Result<String, VpMessageClientError>
    where
        T: DeserializeOwned,
        DisclosureErrorResponse<T>: Into<VpMessageClientError>,
    {
        // If the HTTP response code is 4xx or 5xx, parse the JSON as an error
        let status = response.status();
        if status.is_client_error() || status.is_server_error() {
            // Under `allow_insecure_url` (test-bed builds) third-party verifiers may return
            // error responses with `error` values not covered by our strict enums. Read the body
            // once and attempt a lenient JSON decode; if that fails, surface a generic error
            // carrying the raw body for debugging rather than crashing with a serde decode error.
            #[cfg(feature = "allow_insecure_url")]
            {
                let body = response.text().await?;
                match serde_json::from_str::<DisclosureErrorResponse<T>>(&body) {
                    Ok(error) => return Err(error.into()),
                    Err(decode_err) => {
                        tracing::warn!(
                            "allow_insecure_url: verifier returned HTTP {} with un-decodable body: {} \
                             (decode error: {})",
                            status,
                            body,
                            decode_err
                        );
                        return Err(VpMessageClientError::Json(decode_err));
                    }
                }
            }
            #[cfg(not(feature = "allow_insecure_url"))]
            {
                let error = response.json::<DisclosureErrorResponse<T>>().await?;
                return Err(error.into());
            }
        }
        let body = response.text().await?;

        Ok(body)
    }

    /// If the RP does not wish to specify a redirect URI, e.g. in case of cross device flows,
    /// the spec requires an empty JSON object, i.e. `{}`.
    async fn handle_vp_response<T>(response: Response) -> Result<Option<BaseUrl>, VpMessageClientError>
    where
        T: DeserializeOwned,
        DisclosureErrorResponse<T>: Into<VpMessageClientError>,
    {
        let response_body = Self::get_body_from_response(response).await?;
        let response: VpResponse = serde_json::from_str(&response_body)?;

        Ok(response.redirect_uri)
    }
}

impl VpMessageClient for HttpVpMessageClient {
    async fn get_authorization_request(
        &self,
        url: BaseUrl,
        wallet_nonce: Option<String>,
    ) -> Result<UnverifiedJwt<VpAuthorizationRequest, HeaderWithX5c>, VpMessageClientError> {
        let method = match wallet_nonce {
            Some(_) => Method::POST,
            None => Method::GET,
        };

        let mut request = self
            .http_client
            .request(method, url.into_inner())
            .header(ACCEPT, APPLICATION_OAUTH_AUTHZ_REQ_JWT.as_ref());

        if wallet_nonce.is_some() {
            request = request.form(&WalletRequest { wallet_nonce });
        }

        request
            .send()
            .map_err(VpMessageClientError::from)
            .and_then(|response| async {
                let jwt = Self::get_body_from_response::<GetRequestErrorCode>(response)
                    .await?
                    .parse()?;

                Ok(jwt)
            })
            .await
    }

    async fn send_authorization_response(
        &self,
        url: BaseUrl,
        jwe: String,
    ) -> Result<Option<BaseUrl>, VpMessageClientError> {
        self.http_client
            .post(url.into_inner())
            .form(&VpToken { response: jwe })
            .send()
            .map_err(VpMessageClientError::from)
            .and_then(|response| async {
                let redirect_uri = Self::handle_vp_response::<PostAuthResponseErrorCode>(response).await?;

                Ok(redirect_uri)
            })
            .await
    }

    async fn send_authorization_response_direct_post(
        &self,
        url: BaseUrl,
        vp_token: String,
        state: Option<String>,
    ) -> Result<Option<BaseUrl>, VpMessageClientError> {
        #[derive(serde::Serialize)]
        struct DirectPostBody {
            vp_token: String,
            #[serde(skip_serializing_if = "Option::is_none")]
            state: Option<String>,
        }

        self.http_client
            .post(url.into_inner())
            .form(&DirectPostBody { vp_token, state })
            .send()
            .map_err(VpMessageClientError::from)
            .and_then(|response| async {
                let redirect_uri = Self::handle_vp_response::<PostAuthResponseErrorCode>(response).await?;
                Ok(redirect_uri)
            })
            .await
    }

    async fn send_error(
        &self,
        url: BaseUrl,
        error: AuthorizationErrorResponse<VpAuthorizationErrorCode>,
    ) -> Result<Option<BaseUrl>, VpMessageClientError> {
        self.http_client
            .post(url.into_inner())
            .form(&error)
            .send()
            .map_err(VpMessageClientError::from)
            .and_then(|response| async {
                let redirect_uri = Self::handle_vp_response::<PostAuthResponseErrorCode>(response).await?;

                Ok(redirect_uri)
            })
            .await
    }
}
