//
//  SessionError+TwoMLSPQBinding.swift
//  TwoMLSPQ
//
//  Total translation of the TwoMLSPQ backend's error cases into the abstract
//  SessionError. This is the ONLY file allowed to name TwoMlsPqError; the wrapper's
//  restore and export entry points route their throws through it.
//

import Foundation
import TwoMLSPQBinding
import TwoMLSPQTypes

/// The wrapper entry point an error escaped from. The crate's `Mls` and `SessionNotReady`
/// mean different things at the two.
enum PQErrorSurface {
	/// Restoring a stored row: an `Mls` here is state that cannot be decoded.
	case restore
	/// Exporting a restored row: an `Mls` here asks for a reload and a retry.
	case migrationExport
}

extension SessionError {
	/// Translate one backend error at a known surface. Exhaustive over every
	/// `TwoMlsPqError` case — a binding bump that adds a case fails compilation
	/// HERE (no `default`), which is part of the re-sync ritual (see the contract
	/// ladder in PQSession.swift). Everything else — including the fileprivate
	/// UniffiInternalError / rustPanic — falls through to `.internalError`.
	init(pqError error: any Error, at surface: PQErrorSurface) {
		switch error {
		case let pq as TwoMlsPqError:
			let code: Code
			var detail: String? = nil
			switch pq {
			case .Mls:
				switch surface {
				case .migrationExport:
					code = .checkpointPending
					detail =
						"the export hit a torn in-memory state; reload the row and export again."
				case .restore:
					code = .internalError
				}
			case .PskBinding:
				code = .internalError
			case .InvalidKeyPackage:
				code = .invalidKeyPackage
			case .MissingWelcome:
				code = .missingWelcome
			case .PqNotAvailable:
				code = .pqUnavailable
			case .SessionNotEstablished:
				code = .sessionNotEstablished
			case .SessionNotReady:
				code = .sequenceViolation
			case .ProposalRejected:
				code = .proposalRejected
			case .DecryptionFailed:
				code = .decryptionFailed
			case .StaleFrame:
				code = .staleFrame
			case .ArchiveInvalid:
				code = .archiveInvalid
			case .DuplicateWelcome:
				code = .duplicateWelcome
			case .InvitationSpent:
				code = .invitationSpent
			case .UnsupportedCipherSuite:
				code = .unsupportedCipherSuite
			case .CipherSuiteMismatch:
				code = .cipherSuiteMismatch
			case .EpochDesync:
				code = .epochDesync
			case .UnexpectedWelcome:
				code = .unexpectedWelcome
			case .InvalidClientId:
				code = .invalidClientId
			case .RemoteIdentityMismatch:
				code = .identityMismatch
			case .BootstrapKpMismatch:
				code = .bootstrapKpMismatch
			case .CredentialRejected:
				code = .credentialRejected
			case .ApqInfoMismatch:
				code = .apqInfoMismatch
			case .SinkAlreadyInstalled:
				code = .sinkAlreadyInstalled
			case .AppBindingMismatch:
				code = .appBindingMismatch
			case .DuplicateSideBand:
				code = .duplicateSideBand
			case .BindApplyFailed:
				code = .bindApplyFailed
			case .BindDischargeFailed:
				code = .bindDischargeFailed
			case .BindTriggerFailed:
				code = .bindTriggerFailed
			case .EstablishmentEnvelopeRequired:
				code = .establishmentEnvelopeRequired
			case .EstablishmentCreatorMismatch:
				code = .establishmentCreatorMismatch
			case .EstablishmentEnvelopeConflict:
				code = .establishmentEnvelopeConflict
			case .AttachmentComponentUnavailable:
				code = .attachmentComponentUnavailable
			}
			self.init(code: code, underlying: pq, detail: detail)

		default:
			self.init(
				code: .internalError, underlying: error,
				detail: "opaque backend failure at \(surface) — "
					+ "discard the session object, do not persist")
		}
	}
}
