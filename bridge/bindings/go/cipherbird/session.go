package cipherbird

/*
#include "cipherbird_c.h"
#include <stdlib.h>
*/
import "C"

import "runtime"

// ===============================================================================
// Session - post-quantum forward-secret ratchet (hybrid KEM Double Ratchet)
//
// A live, back-and-forth channel with forward secrecy AND post-compromise
// security, all post-quantum (the asymmetric ratchet is X25519+ML-KEM-768). Where
// Flagship/Fortress seal to a static recipient key, a Session self-heals: a
// one-time state leak stops compromising the channel once each side ratchets.
//
//	// Bob (responder)
//	pre := cipherbird.GenerateSessionPrekey()            // publish pre.Public
//	// Alice (initiator)
//	alice, _ := cipherbird.InitiateSession(pre.Public)
//	hs, _ := alice.Handshake()                          // send hs to Bob
//	msg, _ := alice.Encrypt([]byte("hi"), nil)
//	// Bob
//	bob, _ := cipherbird.AcceptSession(hs, pre.Public, pre.Secret)
//	pt, _ := bob.Decrypt(msg, nil)
// ===============================================================================

// Session is a stateful ratchet channel. Not safe for concurrent use; Close when done.
type Session struct{ handle C.CryptoSession }

func wrapSession(h C.CryptoSession) *Session {
	s := &Session{handle: h}
	runtime.SetFinalizer(s, func(s *Session) { s.Close() })
	return s
}

// GenerateSessionPrekey generates a responder prekey (a hybrid-KEM keypair).
// Publish Public; keep the pair to AcceptSession an incoming handshake.
func GenerateSessionPrekey() KeyPair {
	return keyPair(func(out *C.CryptoKeyPair) C.CryptoStatus {
		return C.cipherbird_session_generate_prekey(out)
	})
}

// InitiateSession (initiator) starts a session to responderPrekeyPublic. Call
// Handshake() on the returned session for the message to send to the responder.
func InitiateSession(responderPrekeyPublic []byte) (*Session, error) {
	var h C.CryptoSession
	if err := call(func() C.CryptoStatus {
		return C.cipherbird_session_initiate(u8(responderPrekeyPublic), C.size_t(len(responderPrekeyPublic)), &h)
	}); err != nil {
		return nil, err
	}
	return wrapSession(h), nil
}

// Handshake returns the message an initiator must send to the responder
// (AcceptSession). Empty on a responder session.
func (s *Session) Handshake() ([]byte, error) {
	defer runtime.KeepAlive(s)
	return callBuf(func(out *C.CryptoBuffer) C.CryptoStatus {
		return C.cipherbird_session_handshake(s.handle, out)
	})
}

// AcceptSession (responder) accepts an incoming handshake with your prekey pair.
func AcceptSession(handshake, prekeyPublic, prekeySecret []byte) (*Session, error) {
	var h C.CryptoSession
	if err := call(func() C.CryptoStatus {
		return C.cipherbird_session_accept(u8(handshake), C.size_t(len(handshake)),
			u8(prekeyPublic), C.size_t(len(prekeyPublic)), u8(prekeySecret), C.size_t(len(prekeySecret)), &h)
	}); err != nil {
		return nil, err
	}
	return wrapSession(h), nil
}

// Encrypt the next outgoing message (advances the sending ratchet). aad may be nil.
func (s *Session) Encrypt(plaintext, aad []byte) ([]byte, error) {
	defer runtime.KeepAlive(s)
	return callBuf(func(out *C.CryptoBuffer) C.CryptoStatus {
		return C.cipherbird_session_encrypt(s.handle,
			u8(plaintext), C.size_t(len(plaintext)), u8(aad), C.size_t(len(aad)), out)
	})
}

// Decrypt an incoming message. Handles ratchet turns + out-of-order delivery, and
// is transactional: a rejected message leaves the session usable.
func (s *Session) Decrypt(message, aad []byte) ([]byte, error) {
	defer runtime.KeepAlive(s)
	return callBuf(func(out *C.CryptoBuffer) C.CryptoStatus {
		return C.cipherbird_session_decrypt(s.handle,
			u8(message), C.size_t(len(message)), u8(aad), C.size_t(len(aad)), out)
	})
}

// Close frees the native session. Safe to call more than once.
func (s *Session) Close() {
	if s.handle != nil {
		C.cipherbird_session_free(s.handle)
		s.handle = nil
	}
}
