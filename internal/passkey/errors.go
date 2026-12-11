package passkey

import "errors"

// Errors returned by the package. Every error wraps exactly one of them, so a
// caller picks the message for the browser with errors.Is and logs err itself
// (which may carry detail from the WebAuthn library – never show that).
var (
	// ErrNoCredentials: the person has no passkey registered.
	ErrNoCredentials = errors.New("no passkey registered")

	// ErrLimit: the person already has MaxPerPerson passkeys, or the file
	// would grow beyond MaxFileSize.
	ErrLimit = errors.New("passkey limit reached")

	// ErrExpired: the pending ceremony is older than Timeout.
	ErrExpired = errors.New("passkey ceremony expired")

	// ErrBindingMismatch: the pending ceremony was issued for another person,
	// another request id or another content hash.
	ErrBindingMismatch = errors.New("passkey ceremony does not match this request")

	// ErrVerification: the response, the pending blob or the authenticator
	// data did not verify (bad signature, origin, RP ID, challenge, missing
	// user presence or user verification, unknown credential, tampered or
	// malformed input, ...). The wrapped detail is for the log only.
	ErrVerification = errors.New("passkey verification failed")

	// ErrCloneSuspected: the authenticator reports a signature counter that
	// did not increase – two copies of the key may exist. Nothing was updated.
	ErrCloneSuspected = errors.New("passkey signature counter did not increase (possible clone)")

	// ErrDuplicateCredential: the credential id is already registered (to
	// this or another person).
	ErrDuplicateCredential = errors.New("passkey already registered")

	// ErrNotFound: Remove did not find the credential.
	ErrNotFound = errors.New("passkey not found")

	// ErrInvalid: an argument is invalid (empty or oversized oid, bad
	// binding, ...). It indicates a caller bug, not a user error.
	ErrInvalid = errors.New("invalid passkey argument")

	// ErrFileProblem: passkeys.json cannot be read, parsed or written.
	// Nothing was changed.
	ErrFileProblem = errors.New("passkeys file problem")
)
