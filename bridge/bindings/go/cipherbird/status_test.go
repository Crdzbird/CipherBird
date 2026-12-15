package cipherbird

import (
	"errors"
	"runtime"
	"strings"
	"sync"
	"testing"
)

func statusOf(t *testing.T, err error) *Error {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) {
		t.Fatalf("error %v (%T) is not a *cipherbird.Error", err, err)
	}
	return e
}

func TestABIMajorIsFour(t *testing.T) {
	if got := ABIVersion() >> 16; got != 4 {
		t.Fatalf("engine ABI major %d, want 4", got)
	}
	if got := HeaderABIVersion >> 16; got != 4 {
		t.Fatalf("header ABI major %d, want 4", got)
	}
	if !strings.HasPrefix(Version(), "4.") {
		t.Fatalf("engine version %q is not 4.x", Version())
	}
}

func TestStatusNames(t *testing.T) {
	cases := map[Status]string{
		StatusOK:          "CIPHERBIRD_OK",
		StatusArgument:    "CIPHERBIRD_E_ARGUMENT",
		StatusVerify:      "CIPHERBIRD_E_VERIFY",
		StatusFormat:      "CIPHERBIRD_E_FORMAT",
		StatusUnavailable: "CIPHERBIRD_E_UNAVAILABLE",
		StatusNoMem:       "CIPHERBIRD_E_NOMEM",
		StatusBuffer:      "CIPHERBIRD_E_BUFFER",
		StatusState:       "CIPHERBIRD_E_STATE",
		StatusIO:          "CIPHERBIRD_E_IO",
		StatusLimit:       "CIPHERBIRD_E_LIMIT",
		StatusFailed:      "CIPHERBIRD_E_FAILED",
		StatusInternal:    "CIPHERBIRD_E_INTERNAL",
	}
	for s, want := range cases {
		if s.String() != want {
			t.Errorf("Status(%d).String() = %q, want %q", int32(s), s.String(), want)
		}
	}
}

func TestWrongKeyLengthIsArgument(t *testing.T) {
	_, err := XChaCha20Encrypt([]byte("m"), make([]byte, 16), nil)
	e := statusOf(t, err)
	if e.Status != StatusArgument || e.Name != "CIPHERBIRD_E_ARGUMENT" || e.Message == "" {
		t.Fatalf("got %+v, want CIPHERBIRD_E_ARGUMENT with a message", e)
	}
	if !errors.Is(err, ErrArgument) || errors.Is(err, ErrVerify) {
		t.Fatalf("errors.Is does not follow the status: %v", err)
	}
	for _, c := range e.Message {
		if c > 0x7e || (c < 0x20 && c != '\t') {
			t.Fatalf("message is not plain ASCII: %q", e.Message)
		}
	}
	_, err = Blake3Keyed([]byte("m"), make([]byte, 31), 32)
	if statusOf(t, err).Status != StatusArgument {
		t.Fatalf("a short BLAKE3 key is %v, want an argument error", err)
	}
}

func TestTamperedAEADIsVerify(t *testing.T) {
	key, err := SymKeygen()
	if err != nil {
		t.Fatal(err)
	}
	ct, err := XChaCha20Encrypt([]byte("attack at dawn"), key, []byte("aad"))
	if err != nil {
		t.Fatal(err)
	}
	ct[len(ct)-1] ^= 1
	pt, err := XChaCha20Decrypt(ct, key, []byte("aad"))
	if pt != nil {
		t.Fatal("tampered ciphertext produced plaintext")
	}
	if e := statusOf(t, err); e.Status != StatusVerify {
		t.Fatalf("tampered ciphertext: %v (%v), want CIPHERBIRD_E_VERIFY", e.Status, e)
	}
	if !errors.Is(err, ErrVerify) {
		t.Fatalf("errors.Is(err, ErrVerify) is false for %v", err)
	}
}

func TestCorruptedSignatureVerifiesFalse(t *testing.T) {
	kp := Ed25519Keygen()
	msg := []byte("signed")
	sig, err := Ed25519Sign(msg, kp.Secret)
	if err != nil {
		t.Fatal(err)
	}
	if !Ed25519Verify(msg, sig, kp.Public) {
		t.Fatal("a good signature does not verify")
	}
	sig[0] ^= 1
	if Ed25519Verify(msg, sig, kp.Public) {
		t.Fatal("a corrupted signature verifies")
	}
	if Ed25519Verify(msg, sig[:10], kp.Public) {
		t.Fatal("a short signature verifies")
	}
	if !SecureEqual([]byte("abc"), []byte("abc")) || SecureEqual([]byte("abc"), []byte("abd")) {
		t.Fatal("SecureEqual does not follow the check")
	}
}

func TestUnknownTokenFormatIsArgument(t *testing.T) {
	_, err := TokenKeygen("v9.nowhere")
	e := statusOf(t, err)
	if e.Status != StatusArgument {
		t.Fatalf("unknown format: %v, want CIPHERBIRD_E_ARGUMENT", e.Status)
	}
	if !errors.Is(err, ErrTokenFormat) || !errors.Is(err, ErrArgument) {
		t.Fatalf("unknown format does not match ErrTokenFormat and ErrArgument: %v", err)
	}
	k, err := TokenKeygen("v4.local")
	if err != nil {
		t.Fatal(err)
	}
	tok, err := TokenIssue("v4.local", k.Secret, []byte("p"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = TokenAccept("v4.local", tok[:len(tok)-2]+"AA", k.Secret, nil, nil)
	if statusOf(t, err).Status != StatusVerify || !errors.Is(err, ErrPasetoInvalid) {
		t.Fatalf("a tampered token: %v, want CIPHERBIRD_E_VERIFY and ErrPasetoInvalid", err)
	}
}

func TestBadEnvelopeIsFormat(t *testing.T) {
	for _, wire := range [][]byte{{16, 1, 2}, {0}} {
		_, err := PacketDeserialise(wire)
		if s := statusOf(t, err).Status; s != StatusFormat {
			t.Fatalf("truncated packet %x: %v (%v), want CIPHERBIRD_E_FORMAT", wire, s, err)
		}
	}
}

func TestLastErrorStaysOnItsGoroutine(t *testing.T) {
	key, err := SymKeygen()
	if err != nil {
		t.Fatal(err)
	}
	ct, err := XChaCha20Encrypt([]byte("m"), key, nil)
	if err != nil {
		t.Fatal(err)
	}
	ct[len(ct)-1] ^= 1
	var wg sync.WaitGroup
	fail := make(chan string, 64)
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				if (g+i)%2 == 0 {
					_, err := XChaCha20Encrypt([]byte("m"), key[:5], nil)
					if e, ok := err.(*Error); !ok || e.Status != StatusArgument {
						fail <- "argument call gave " + errorText(err)
						return
					}
				} else {
					_, err := XChaCha20Decrypt(ct, key, nil)
					if e, ok := err.(*Error); !ok || e.Status != StatusVerify {
						fail <- "verify call gave " + errorText(err)
						return
					}
				}
				if _, err := SHA256([]byte("ok")); err != nil {
					fail <- "a good call failed: " + err.Error()
					return
				}
				runtime.Gosched()
			}
		}(g)
	}
	wg.Wait()
	close(fail)
	for f := range fail {
		t.Error(f)
	}
}

func errorText(err error) string {
	if err == nil {
		return "no error"
	}
	return err.Error()
}
