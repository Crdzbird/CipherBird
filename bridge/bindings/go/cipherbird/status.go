package cipherbird

/*
#include "cipherbird_c.h"
*/
import "C"

import "runtime"

// Status is the outcome code of an engine call (C ABI v4): StatusOK, or one
// of the failure codes below. A failed call returns an [*Error] that carries
// it, so callers branch on the code instead of parsing the message. New codes
// may appear in a minor engine version; treat an unknown one as a failure.
type Status int32

// The engine's status codes, equal to the CIPHERBIRD_* constants of the C
// header.
const (
	StatusOK          Status = C.CIPHERBIRD_OK
	StatusArgument    Status = C.CIPHERBIRD_E_ARGUMENT
	StatusVerify      Status = C.CIPHERBIRD_E_VERIFY
	StatusFormat      Status = C.CIPHERBIRD_E_FORMAT
	StatusUnavailable Status = C.CIPHERBIRD_E_UNAVAILABLE
	StatusNoMem       Status = C.CIPHERBIRD_E_NOMEM
	StatusBuffer      Status = C.CIPHERBIRD_E_BUFFER
	StatusState       Status = C.CIPHERBIRD_E_STATE
	StatusIO          Status = C.CIPHERBIRD_E_IO
	StatusLimit       Status = C.CIPHERBIRD_E_LIMIT
	StatusFailed      Status = C.CIPHERBIRD_E_FAILED
	StatusInternal    Status = C.CIPHERBIRD_E_INTERNAL
)

// String returns the status's constant name, for example
// "CIPHERBIRD_E_VERIFY", as cipherbird_status_name gives it.
func (s Status) String() string {
	return C.GoString(C.cipherbird_status_name(C.CryptoStatus(s)))
}

// Error is the error a failed engine call returns. Status is the engine's
// code, Name its constant name and Message the engine's description of the
// failure (cipherbird_last_error, plain ASCII, never secret material and not
// a stable interface). errors.Is(err, ErrVerify) and the other Err* status
// values below match on Status alone. Some families also match a sentinel
// they returned before C ABI v4 (for example ErrPasetoInvalid), so existing
// errors.Is checks keep working.
type Error struct {
	Status  Status
	Name    string
	Message string

	legacy   error
	sentinel bool
}

// Error returns the engine's message, as the binding's errors read before
// C ABI v4, or the status name when the engine left no message.
func (e *Error) Error() string {
	if e.Message == "" {
		return e.Name
	}
	return e.Message
}

// Is reports whether target is one of the Err* status values below with
// the same Status.
func (e *Error) Is(target error) bool {
	t, ok := target.(*Error)
	return ok && t.sentinel && t.Status == e.Status
}

// Unwrap returns the family's pre-v4 sentinel error, if the call has one.
func (e *Error) Unwrap() error { return e.legacy }

func statusValue(s Status) *Error {
	return &Error{Status: s, Name: s.String(), sentinel: true}
}

// Values to test a returned error against with errors.Is; each matches any
// *Error with that Status.
var (
	ErrArgument    = statusValue(StatusArgument)
	ErrVerify      = statusValue(StatusVerify)
	ErrFormat      = statusValue(StatusFormat)
	ErrUnavailable = statusValue(StatusUnavailable)
	ErrNoMem       = statusValue(StatusNoMem)
	ErrBuffer      = statusValue(StatusBuffer)
	ErrState       = statusValue(StatusState)
	ErrIO          = statusValue(StatusIO)
	ErrLimit       = statusValue(StatusLimit)
	ErrFailed      = statusValue(StatusFailed)
	ErrInternal    = statusValue(StatusInternal)
)

// lastError builds the *Error of a failed call. It must run on the OS thread
// that made the call, before any other engine call on it.
func lastError(s C.CryptoStatus) *Error {
	st := Status(s)
	return &Error{Status: st, Name: st.String(), Message: C.GoString(C.cipherbird_last_error())}
}

// call runs f, one engine call that returns a CryptoStatus, with the
// goroutine pinned to its OS thread, and on failure reads the thread-local
// message before the goroutine can move. Every fallible engine call goes
// through it.
func call(f func() C.CryptoStatus) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if s := f(); s != C.CIPHERBIRD_OK {
		return lastError(s)
	}
	return nil
}

// callBuf runs a call that writes a CryptoBuffer and returns its bytes in a
// Go slice, freeing the C buffer. An empty result is nil.
func callBuf(f func(out *C.CryptoBuffer) C.CryptoStatus) ([]byte, error) {
	var out C.CryptoBuffer
	if err := call(func() C.CryptoStatus { return f(&out) }); err != nil {
		return nil, err
	}
	return goBytes(out), nil
}

// callCheck runs a check (a verify or an equality): true when it holds,
// false with a nil error when it does not (CIPHERBIRD_E_VERIFY), and false
// with the error when the check could not be made.
func callCheck(f func() C.CryptoStatus) (bool, error) {
	err := call(f)
	if err == nil {
		return true, nil
	}
	if err.(*Error).Status == StatusVerify {
		return false, nil
	}
	return false, err
}

// check is callCheck for the binding's bool APIs: true only when the check
// holds; any failure, including a wrong argument, is false, as before v4.
func check(f func() C.CryptoStatus) bool {
	ok, _ := callCheck(f)
	return ok
}

// succeeds runs a call whose only result is success or failure and reports
// whether it succeeded, for the binding's bool APIs.
func succeeds(f func() C.CryptoStatus) bool {
	return call(f) == nil
}

// callKeyPair runs a call that writes a CryptoKeyPair and copies it out.
func callKeyPair(f func(out *C.CryptoKeyPair) C.CryptoStatus) (KeyPair, error) {
	var kp C.CryptoKeyPair
	if err := call(func() C.CryptoStatus { return f(&kp) }); err != nil {
		return KeyPair{}, err
	}
	return KeyPair{Public: goBytes(kp.public_key), Secret: goBytes(kp.secret_key)}, nil
}

// keyPair is callKeyPair for the APIs that return a KeyPair without an
// error: a failure gives an empty KeyPair, as before v4.
func keyPair(f func(out *C.CryptoKeyPair) C.CryptoStatus) KeyPair {
	kp, _ := callKeyPair(f)
	return kp
}

// goError is the *Error of a check the binding makes before calling the
// engine, such as a wrong key length: Status s, and cause as both the
// message and the error errors.Is also matches.
func goError(s Status, cause error) error {
	return &Error{Status: s, Name: s.String(), Message: cause.Error(), legacy: cause}
}

// withLegacy attaches a pre-v4 sentinel to an *Error so errors.Is matches
// both. A nil or non-*Error err is returned unchanged.
func withLegacy(err error, legacy error) error {
	if e, ok := err.(*Error); ok && legacy != nil {
		e.legacy = legacy
	}
	return err
}
