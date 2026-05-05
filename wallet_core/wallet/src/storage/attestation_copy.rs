use uuid::Uuid;

use attestation_data::attributes::Attributes;
use attestation_data::auth::Organization;
use attestation_data::auth::issuer_auth::IssuerRegistration;
use attestation_data::credential_payload::PreviewableCredentialPayload;
use attestation_data::validity::ValidityWindow;
use attestation_types::claim_path::ClaimPath;
use crypto::x509::BorrowingCertificateExtension;
use mdoc::IssuerSigned;
use mdoc::holder::Mdoc;
use mdoc::holder::disclosure::MissingAttributesError;
use mdoc::holder::disclosure::PartialMdoc;
use sd_jwt::sd_jwt::UnsignedSdJwtPresentation;
use sd_jwt::sd_jwt::VerifiedSdJwt;
use sd_jwt_vc_metadata::NormalizedTypeMetadata;
use token_status_list::verification::verifier::RevocationStatus;
use utils::vec_at_least::VecNonEmpty;

use crate::AttestationIdentity;
use crate::AttestationPresentation;
use crate::attestation::AttestationPresentationConfig;
use crate::attestation::AttestationValidity;

#[derive(Debug, thiserror::Error)]
pub enum PartialAttestationError {
    #[error("requested path not present in mdoc attestation: {0}")]
    MsoMdoc(#[from] MissingAttributesError),

    #[error("requested path not present in SD-JWT attestation: {0}")]
    SdJwt(#[from] sd_jwt::error::ClaimError),
}

/// An attestation that is present in the wallet database, part of [`StoredAttestationCopy`].
#[derive(Debug, Clone)]
#[expect(
    clippy::large_enum_variant,
    reason = "in practice, variants are less different in size"
)]
pub enum StoredAttestation {
    MsoMdoc {
        mdoc: Mdoc,
    },
    SdJwt {
        // Note that the WSCD key identifier is returned here, in case
        // (part of) the attestation will be disclosed to a verifier
        key_identifier: String,
        sd_jwt: VerifiedSdJwt,
    },
}

/// An instance of an attestation copy as it is contained in the wallet database, which contains both the column id for
/// that particular copy and the foreign key id for its attestation parent.
#[derive(Debug, Clone)]
#[cfg_attr(test, derive(derive_more::Constructor))]
pub struct StoredAttestationCopy {
    pub(super) attestation_id: Uuid,
    pub(super) attestation_copy_id: Uuid,
    pub(super) validity_window: ValidityWindow,
    pub(super) attestation: StoredAttestation,
    pub(super) normalized_metadata: NormalizedTypeMetadata,
    pub(super) revocation_status: Option<RevocationStatus>,
}

/// A subset of the attributes of an attestation that is present in the wallet database. In this sense it represents a
/// partial version of [`DisclosedAttestation`].
#[derive(Debug, Clone)]
pub enum PartialAttestation {
    MsoMdoc {
        partial_mdoc: Box<PartialMdoc>,
    },
    SdJwt {
        key_identifier: String,
        sd_jwt: Box<UnsignedSdJwtPresentation>,
    },
}

/// A version of an attestation in the wallet database which contains a subset of its original attributes and whose
/// intended purpose is disclosure. It contains the column id for the copy in the database that is its source, the
/// partial attestation itself and an [`AttestationPresentation`] of the partial attestation that can be shown to the
/// user for approval. This type is always derived from [`StoredAttestationCopy`].
#[derive(Debug, Clone)]
#[cfg_attr(test, derive(derive_more::Constructor))]
pub struct DisclosableAttestation {
    attestation_copy_id: Uuid,
    partial_attestation: PartialAttestation,
    presentation: AttestationPresentation,
}

fn attestation_presentation_from_issuer_signed(
    issuer_signed: IssuerSigned,
    attestation_id: Uuid,
    normalized_metadata: NormalizedTypeMetadata,
    issuer_organization: Box<Organization>,
    validity: AttestationValidity,
    config: &impl AttestationPresentationConfig,
) -> AttestationPresentation {
    let entries = issuer_signed.into_entries_by_namespace();
    match AttestationPresentation::create_from_mdoc(
        AttestationIdentity::Fixed { id: attestation_id },
        normalized_metadata.clone(),
        issuer_organization.clone(),
        validity.clone(),
        entries,
        config,
    ) {
        Ok(p) => p,
        Err(error) => {
            // Fallback for externally-issued mdocs whose stored metadata may not list every
            // disclosed attribute. Build an empty-attribute presentation so the card still
            // renders on the dashboard rather than crashing the wallet.
            tracing::warn!(
                "Stored mdoc could not be converted to AttestationPresentation: {error}. \
                 Falling back to empty attributes so the card still renders."
            );
            let (attestation_type, display_metadata, _claims, _schema) =
                normalized_metadata.into_presentation_components();
            AttestationPresentation {
                identity: AttestationIdentity::Fixed { id: attestation_id },
                attestation_type,
                display_metadata,
                issuer: issuer_organization,
                validity,
                attributes: Vec::new(),
            }
        }
    }
}

fn attestation_presentation_from_sd_jwt(
    sd_jwt: &VerifiedSdJwt,
    attestation_id: Uuid,
    normalized_metadata: NormalizedTypeMetadata,
    issuer_organization: Box<Organization>,
    validity: AttestationValidity,
    config: &impl AttestationPresentationConfig,
) -> AttestationPresentation {
    let decoded = sd_jwt
        .decoded_claims()
        .expect("a stored SD-JWT attestation should have decoded claims");

    match AttestationPresentation::create_from_sd_jwt_claims(
        AttestationIdentity::Fixed { id: attestation_id },
        normalized_metadata.clone(),
        issuer_organization.clone(),
        validity.clone(),
        decoded,
        config,
    ) {
        Ok(p) => p,
        Err(error) => {
            // Fallback for externally-issued credentials whose stored metadata may not list
            // every disclosed claim. Build an empty-attribute presentation so the card still
            // renders on the dashboard rather than crashing the wallet.
            tracing::warn!(
                "Stored SD-JWT could not be converted to AttestationPresentation: {error}. \
                 Falling back to empty attributes so the card still renders."
            );
            let (attestation_type, display_metadata, _claims, _schema) =
                normalized_metadata.into_presentation_components();
            AttestationPresentation {
                identity: AttestationIdentity::Fixed { id: attestation_id },
                attestation_type,
                display_metadata,
                issuer: issuer_organization,
                validity,
                attributes: Vec::new(),
            }
        }
    }
}

impl StoredAttestation {
    /// Extract the [`IssuerRegistration`] from a stored attestation by parsing it from the issuer certificate.
    ///
    /// For externally-issued credentials (e.g. ITB test bed) the certificate may not carry the
    /// nl-wallet `IssuerRegistration` X.509 extension. In that case we fall back to a default
    /// registration whose Organization is derived from the SD-JWT `iss` claim — so the card still
    /// renders on the dashboard rather than crashing the wallet on display.
    fn issuer_registration(&self) -> IssuerRegistration {
        // mdoc cert lookup may fail for externally-issued credentials whose COSE places the
        // x5c chain somewhere we don't expect (e.g. protected header). Treat that the same
        // as "no IssuerRegistration extension" — fall through to the placeholder below.
        let mdoc_cert = match self {
            Self::MsoMdoc { mdoc } => match mdoc.issuer_certificate() {
                Ok(c) => Some(c),
                Err(e) => {
                    tracing::warn!("mdoc issuer_certificate lookup failed: {e}");
                    None
                }
            },
            Self::SdJwt { .. } => None,
        };
        let issuer_certificate: Option<&_> = match self {
            Self::MsoMdoc { .. } => mdoc_cert.as_ref(),
            Self::SdJwt { sd_jwt, .. } => Some(sd_jwt.issuer_certificate()),
        };

        let registration = issuer_certificate.and_then(|cert| IssuerRegistration::from_certificate(cert).ok().flatten());
        match registration {
            Some(reg) => reg,
            None => {
                // Fallback: build a minimal IssuerRegistration from the SD-JWT `iss` claim so
                // externally-issued credentials still render. For mdoc we use a generic placeholder.
                let iss = match self {
                    Self::SdJwt { sd_jwt, .. } => sd_jwt.claims().iss.to_string(),
                    Self::MsoMdoc { .. } => String::from("External Issuer"),
                };
                IssuerRegistration {
                    organization: Box::new(attestation_data::auth::Organization {
                        display_name: vec![("en", iss.as_str())].into(),
                        legal_name: vec![("en", iss.as_str())].into(),
                        ..attestation_data::auth::Organization::default()
                    }),
                }
            }
        }
    }
}

impl StoredAttestationCopy {
    pub fn attestation_id(&self) -> Uuid {
        self.attestation_id
    }

    pub fn attestation_copy_id(&self) -> Uuid {
        self.attestation_copy_id
    }

    /// Checks if the stored attestation matches a list of claim paths.
    pub fn matches_requested_attributes<'a, 'b>(
        &'a self,
        claim_paths: impl IntoIterator<Item = &'b VecNonEmpty<ClaimPath>>,
    ) -> bool {
        match &self.attestation {
            StoredAttestation::MsoMdoc { mdoc } => {
                mdoc.issuer_signed().matches_requested_attributes(claim_paths).is_ok()
            }
            StoredAttestation::SdJwt { sd_jwt, .. } => {
                // TODO VerifiedSdJwt should have a way to directly check if paths are present (PVW-4998)
                // Convert to Attributes to check if the paths are all present.
                let attributes: Attributes = sd_jwt
                    .decoded_claims()
                    .expect("a stored SD-JWT attestation should have decoded claims")
                    .try_into()
                    .expect("a stored SD-JWT attestation should have decoded claims");

                attributes.has_claim_paths(claim_paths)
            }
        }
    }

    pub fn attestation_type(&self) -> &str {
        self.normalized_metadata.vct()
    }

    /// Returns true if this attestation was issued externally (e.g. via the ITB credential offer flow)
    /// and uses a holder key the Wallet Provider does not manage. The disclosure flow should prefer
    /// WP-managed credentials over these because the WP cannot sign for an external key.
    pub fn is_externally_issued(&self) -> bool {
        match &self.attestation {
            StoredAttestation::SdJwt { key_identifier, .. } => key_identifier.starts_with("external:"),
            StoredAttestation::MsoMdoc { .. } => false,
        }
    }

    pub fn into_attributes(self) -> Attributes {
        match self.attestation {
            StoredAttestation::MsoMdoc { mdoc } => Attributes::from_mdoc_attributes(
                &self.normalized_metadata,
                mdoc.into_issuer_signed().into_entries_by_namespace(),
            )
            .expect("a stored mdoc attestation should convert to Attributes without errors"),
            StoredAttestation::SdJwt { sd_jwt, .. } => Attributes::try_from(
                sd_jwt
                    .decoded_claims()
                    .expect("a stored SD-JWT attestation should decode to its claims without errors"),
            )
            .expect("a stored SD-JWT attestation should convert to Attributes without errors"),
        }
    }

    /// Convert the stored attestation into a [`PreivewableCredentialPayload`], to be able to compare it to a received
    /// preview.
    pub fn into_previewable_credential_payload(self) -> PreviewableCredentialPayload {
        match self.attestation {
            StoredAttestation::MsoMdoc { mdoc } => {
                PreviewableCredentialPayload::from_mdoc(mdoc, &self.normalized_metadata)
                    .expect("a stored mdoc attestation should convert to CredentialPayload without errors")
            }
            StoredAttestation::SdJwt { sd_jwt, .. } => PreviewableCredentialPayload::from_sd_jwt(sd_jwt)
                .expect("a stored SD-JWT attestation should convert to CredentialPayload without errors"),
        }
    }

    /// Convert the stored attestation (which may contain a subset of the attributes)
    /// to an [`AttestationPresentation`] that can be displayed to the user.
    pub fn into_attestation_presentation(self, config: &impl AttestationPresentationConfig) -> AttestationPresentation {
        let issuer_registration = self.attestation.issuer_registration();

        match self.attestation {
            StoredAttestation::MsoMdoc { mdoc } => attestation_presentation_from_issuer_signed(
                mdoc.into_issuer_signed(),
                self.attestation_id,
                self.normalized_metadata,
                issuer_registration.organization,
                AttestationValidity {
                    revocation_status: self.revocation_status,
                    validity_window: self.validity_window,
                },
                config,
            ),
            StoredAttestation::SdJwt { sd_jwt, .. } => attestation_presentation_from_sd_jwt(
                &sd_jwt,
                self.attestation_id,
                self.normalized_metadata,
                issuer_registration.organization,
                AttestationValidity {
                    revocation_status: self.revocation_status,
                    validity_window: self.validity_window,
                },
                config,
            ),
        }
    }
}

impl PartialAttestation {
    fn try_new<'a>(
        attestation: StoredAttestation,
        claim_paths: impl IntoIterator<Item = &'a VecNonEmpty<ClaimPath>>,
    ) -> Result<Self, PartialAttestationError> {
        let partial_attestation = match attestation {
            StoredAttestation::MsoMdoc { mdoc } => {
                let partial_mdoc = PartialMdoc::try_new(mdoc, claim_paths)?;

                PartialAttestation::MsoMdoc {
                    partial_mdoc: Box::new(partial_mdoc),
                }
            }
            StoredAttestation::SdJwt { key_identifier, sd_jwt } => {
                let unsigned_presentation = claim_paths
                    .into_iter()
                    .try_fold(sd_jwt.into_presentation_builder(), |builder, claim_path| {
                        builder.disclose(claim_path)
                    })?
                    .finish();

                PartialAttestation::SdJwt {
                    key_identifier,
                    sd_jwt: Box::new(unsigned_presentation),
                }
            }
        };

        Ok(partial_attestation)
    }
}

impl DisclosableAttestation {
    pub fn try_new<'a>(
        attestation_copy: StoredAttestationCopy,
        claim_paths: impl IntoIterator<Item = &'a VecNonEmpty<ClaimPath>>,
        presentation_config: &impl AttestationPresentationConfig,
    ) -> Result<Self, PartialAttestationError> {
        let StoredAttestationCopy {
            attestation_id,
            attestation_copy_id,
            attestation,
            normalized_metadata,
            revocation_status,
            validity_window,
            ..
        } = attestation_copy;

        let issuer_registration = attestation.issuer_registration();
        let partial_attestation = PartialAttestation::try_new(attestation, claim_paths)?;

        let presentation = match &partial_attestation {
            PartialAttestation::MsoMdoc { partial_mdoc } => attestation_presentation_from_issuer_signed(
                partial_mdoc.issuer_signed().clone(),
                attestation_id,
                normalized_metadata,
                issuer_registration.organization,
                AttestationValidity {
                    revocation_status,
                    validity_window,
                },
                presentation_config,
            ),
            PartialAttestation::SdJwt { sd_jwt, .. } => attestation_presentation_from_sd_jwt(
                sd_jwt.as_ref().as_ref(),
                attestation_id,
                normalized_metadata,
                issuer_registration.organization,
                AttestationValidity {
                    revocation_status,
                    validity_window,
                },
                presentation_config,
            ),
        };

        let disclosable_attestation = Self {
            attestation_copy_id,
            partial_attestation,
            presentation,
        };

        Ok(disclosable_attestation)
    }

    pub fn attestation_copy_id(&self) -> Uuid {
        self.attestation_copy_id
    }

    pub fn partial_attestation(&self) -> &PartialAttestation {
        &self.partial_attestation
    }

    pub fn into_partial_attestation(self) -> PartialAttestation {
        self.partial_attestation
    }

    pub fn presentation(&self) -> &AttestationPresentation {
        &self.presentation
    }

    pub fn into_presentation(self) -> AttestationPresentation {
        self.presentation
    }
}

#[cfg(test)]
mod tests {
    use std::sync::LazyLock;

    use chrono::Utc;
    use futures::FutureExt;
    use itertools::Itertools;
    use p256::ecdsa::SigningKey;
    use rand_core::OsRng;
    use ssri::Integrity;
    use uuid::Uuid;

    use attestation_data::auth::issuer_auth::IssuerRegistration;
    use attestation_data::credential_payload::CredentialPayload;
    use attestation_data::credential_payload::PreviewableCredentialPayload;
    use attestation_data::validity::ValidityWindow;
    use attestation_data::x509::generate::mock::generate_issuer_mock_with_registration;
    use attestation_types::claim_path::ClaimPath;
    use attestation_types::pid_constants::PID_ATTESTATION_TYPE;
    use attestation_types::pid_constants::PID_BSN;
    use attestation_types::status_claim::StatusClaim;
    use crypto::server_keys::KeyPair;
    use crypto::server_keys::generate::Ca;
    use mdoc::holder::Mdoc;
    use sd_jwt_vc_metadata::NormalizedTypeMetadata;
    use utils::generator::mock::MockTimeGenerator;
    use utils::vec_at_least::VecNonEmpty;
    use utils::vec_nonempty;

    use crate::config::test::test_wallet_config;

    use super::DisclosableAttestation;
    use super::PartialAttestation;
    use super::StoredAttestation;
    use super::StoredAttestationCopy;

    static ATTESTATION_ID: LazyLock<Uuid> = LazyLock::new(Uuid::new_v4);

    fn mdoc_stored_attestation_copy(issuer_keypair: &KeyPair) -> (StoredAttestationCopy, VecNonEmpty<ClaimPath>) {
        let payload_preview = PreviewableCredentialPayload::nl_pid_example(&MockTimeGenerator::default());

        let holder_privkey = SigningKey::random(&mut OsRng);
        let (issuer_signed, mso) = CredentialPayload::from_previewable_credential_payload_unvalidated(
            payload_preview,
            Utc::now(),
            holder_privkey.verifying_key(),
            Integrity::from(""),
            StatusClaim::new_mock(),
        )
        .unwrap()
        .into_signed_mdoc(issuer_keypair)
        .now_or_never()
        .unwrap()
        .unwrap();

        let mdoc = Mdoc::new_unverified(mso, "mdoc_key_id".to_string(), issuer_signed);
        let copy = StoredAttestationCopy {
            attestation_id: *ATTESTATION_ID,
            attestation_copy_id: Uuid::new_v4(),
            attestation: StoredAttestation::MsoMdoc { mdoc },
            normalized_metadata: NormalizedTypeMetadata::nl_pid_example(),
            revocation_status: None,
            validity_window: ValidityWindow::new_valid_mock(),
        };

        let bsn_path = vec![
            ClaimPath::SelectByKey(PID_ATTESTATION_TYPE.to_string()),
            ClaimPath::SelectByKey(PID_BSN.to_string()),
        ]
        .try_into()
        .unwrap();

        (copy, bsn_path)
    }

    fn sd_jwt_stored_attestation_copy(issuer_keypair: &KeyPair) -> (StoredAttestationCopy, VecNonEmpty<ClaimPath>) {
        let credential_payload = CredentialPayload::nl_pid_example(&MockTimeGenerator::default());
        let sd_jwt = credential_payload
            .into_signed_sd_jwt(&NormalizedTypeMetadata::nl_pid_example(), issuer_keypair)
            .now_or_never()
            .unwrap()
            .unwrap();

        let copy = StoredAttestationCopy {
            attestation_id: *ATTESTATION_ID,
            attestation_copy_id: Uuid::new_v4(),
            attestation: StoredAttestation::SdJwt {
                key_identifier: "sd_jwt_key_id".to_string(),
                sd_jwt: sd_jwt.into_verified(),
            },
            normalized_metadata: NormalizedTypeMetadata::nl_pid_example(),
            revocation_status: None,
            validity_window: ValidityWindow::new_valid_mock(),
        };

        let bsn_path = vec_nonempty![ClaimPath::SelectByKey(PID_BSN.to_string())];

        (copy, bsn_path)
    }

    #[test]
    fn test_stored_attestation_copy() {
        let wallet_config = test_wallet_config();
        let ca = Ca::generate_issuer_mock_ca().unwrap();
        let issuer_registration = IssuerRegistration::new_mock();
        let issuer_keypair = generate_issuer_mock_with_registration(&ca, issuer_registration.clone()).unwrap();

        let (full_presentations, disclosable_presentations): (Vec<_>, Vec<_>) = [
            mdoc_stored_attestation_copy(&issuer_keypair),
            sd_jwt_stored_attestation_copy(&issuer_keypair),
        ]
        .into_iter()
        .map(|(attestation_copy, bsn_path)| {
            // The retrieved `IssuerRegistration` matches the input.
            let full_issuer_registration = attestation_copy.attestation.issuer_registration();
            assert_eq!(full_issuer_registration, issuer_registration);

            // The attestation should contain the BSN attribute path.
            assert!(attestation_copy.matches_requested_attributes([&bsn_path]));

            // The attestation should not contain some incorrect path.
            let missing_path = vec_nonempty![ClaimPath::SelectByKey("missing".to_string())];
            assert!(!attestation_copy.matches_requested_attributes([&missing_path]));

            // The converted `AttestationPresentation` contains multiple attributes.
            let full_presentation = attestation_copy
                .clone()
                .into_attestation_presentation(&wallet_config.pid_attributes);
            assert_eq!(full_presentation.attributes.len(), 5);

            // Selecting a particular attribute for disclosure should only succeed if the path exists.
            let disclosable_attestation =
                DisclosableAttestation::try_new(attestation_copy.clone(), [&bsn_path], &wallet_config.pid_attributes)
                    .expect("converting the full attestation copy to on containing just the BSN should succeed");

            let _error =
                DisclosableAttestation::try_new(attestation_copy, [&missing_path], &wallet_config.pid_attributes)
                    .expect_err("converting the full attestation copy to a partial one should not succeed");

            // The `DisclosableAttestation` contains only one attribute.
            assert_eq!(disclosable_attestation.presentation().attributes.len(), 1);

            // If the format is SD-JWT, the key identifier returned should be the same as the one provided.
            if let PartialAttestation::SdJwt { key_identifier, .. } = disclosable_attestation.partial_attestation() {
                assert_eq!(key_identifier, "sd_jwt_key_id");
            }

            (full_presentation, disclosable_attestation.presentation)
        })
        .unzip();

        // The full and partial `AttestationPresentation`s should be the same for both formats.
        assert!(full_presentations.iter().all_equal());
        assert!(disclosable_presentations.iter().all_equal())
    }
}
