import 'package:wallet_core/core.dart' as core;

import '../../pin/check_pin_usecase.dart';

/// Confirms the user's PIN and completes the credential offer flow:
/// asks the WP to generate the holder key and sign the OID4VCI proof JWT,
/// fetches the credential, and stores it under the WP-managed key identifier
/// so it can later be presented via VP.
class AcceptCredentialOfferIssuanceUseCaseImpl extends CheckPinUseCase {
  AcceptCredentialOfferIssuanceUseCaseImpl();

  @override
  Future<Result<void>> invoke(String pin) async {
    return tryCatch(
      () async => core.acceptCredentialOfferIssuance(pin: pin),
      'Failed to accept credential offer issuance',
    );
  }
}
