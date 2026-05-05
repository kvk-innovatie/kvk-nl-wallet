use crypto::x509::BorrowingCertificate;

use crate::auth::reader_auth::ReaderRegistration;
use crate::x509::CertificateType;
use crate::x509::CertificateTypeError;

#[derive(Debug, Clone)]
pub struct VerifierCertificate {
    certificate: BorrowingCertificate,
    registration: ReaderRegistration,
}

impl VerifierCertificate {
    pub fn try_new(certificate: BorrowingCertificate) -> Result<Option<Self>, CertificateTypeError> {
        let verifier_certificate = match CertificateType::from_certificate(&certificate)? {
            CertificateType::ReaderAuth(reader_registration) => Some(Self {
                certificate,
                registration: reader_registration,
            }),
            _ => None,
        };

        Ok(verifier_certificate)
    }

    /// Construct a VerifierCertificate from a raw certificate and an externally-supplied
    /// [`ReaderRegistration`], bypassing the usual parse from the certificate's custom X.509 extension.
    ///
    /// Intended for test-bed / interop scenarios where third-party verifier certificates do not carry
    /// the nl-wallet `reader_registration` extension. Only use behind a feature flag such as
    /// `allow_insecure_url`.
    pub fn new_unverified(certificate: BorrowingCertificate, registration: ReaderRegistration) -> Self {
        Self {
            certificate,
            registration,
        }
    }

    pub fn certificate(&self) -> &BorrowingCertificate {
        &self.certificate
    }

    pub fn into_certificate(self) -> BorrowingCertificate {
        self.certificate
    }

    pub fn registration(&self) -> &ReaderRegistration {
        &self.registration
    }

    pub fn into_registration(self) -> ReaderRegistration {
        self.registration
    }

    pub fn into_certificate_and_registration(self) -> (BorrowingCertificate, ReaderRegistration) {
        (self.certificate, self.registration)
    }
}
