// Package hmac registers the HMAC signing algorithms HS256 and HS512 with
// Coz. Import it for its side effect:
//
//	import _ "github.com/cyphrme/cozgox/hmac"
//
// HMAC is symmetric: verifying a `sig` needs the same secret that signed it.
// [coz.SigAlgImpl.Verify] receives only `pub`, so an HMAC key stores its
// secret as both `prv` and `pub`. This has security consequences:
//
//   - Holders must keep `pub` secret. Never share or publish an HMAC [coz.Key]
//     with `pub` populated to untrusted parties.
//   - `tmb` is the hash of canonical `alg` and `pub`, so for an HMAC key it
//     is a digest of the secret. Anyone who sees `tmb` can test guesses of a
//     low-entropy secret offline.
//   - [coz.Key.Revoke] puts `pub` in `pay` for keys of 132 bytes or less, so
//     revoking an HMAC key publishes its secret. Do not revoke HMAC keys
//     this way.
//
// Verification compares MACs in constant time with [hmac.Equal].
package hmac

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"hash"

	"github.com/cyphrme/coz"
)

// HMAC signing algs.
const (
	HS256 coz.SigAlg = "HS256"
	HS512 coz.SigAlg = "HS512"
)

// HMAC is the genus of the HMAC algs, and HMACFam is their family. The family
// is not SHA, because Coz rejects family SHA for signing algs.
const (
	HMAC    coz.GenAlg = "HMAC"
	HMACFam coz.FamAlg = "HMAC"
)

// hmacAlg implements [coz.SigAlgImpl] for an HMAC `alg`. The secret is stored
// as both `prv` and `pub`, because verification receives only `pub`.
type hmacAlg struct {
	name    coz.SigAlg
	hash    coz.HshAlg
	newHash func() hash.Hash
	size    int // Key and MAC size in bytes.
}

// Params implements [coz.SigAlgImpl].
func (a hmacAlg) Params() coz.Params {
	return coz.Params{
		Name: string(a.name), Genus: HMAC, Family: HMACFam, Hash: a.hash,
		PubSize: a.size, PrvSize: a.size, SigSize: a.size,
	}
}

// Generate implements [coz.SigAlgImpl], returning a random secret as both
// `prv` and `pub`.
func (a hmacAlg) Generate() (prv, pub coz.B64, err error) {
	prv = make([]byte, a.size)
	if _, err := rand.Read(prv); err != nil {
		return nil, nil, err
	}
	return prv, append(coz.B64(nil), prv...), nil
}

// Pub implements [coz.SigAlgImpl], returning a copy of the secret `prv` as
// `pub`, or nil if `prv` is the wrong length.
func (a hmacAlg) Pub(prv coz.B64) coz.B64 {
	if len(prv) != a.size {
		return nil
	}
	return append(coz.B64(nil), prv...)
}

// mac returns the HMAC of `cad` keyed with secret.
func (a hmacAlg) mac(secret, cad coz.B64) coz.B64 {
	m := hmac.New(a.newHash, secret)
	m.Write(cad)
	return m.Sum(nil)
}

// Sign implements [coz.SigAlgImpl], returning HMAC of `cad` keyed with `prv`.
func (a hmacAlg) Sign(prv, cad coz.B64) (coz.B64, error) {
	if len(prv) != a.size {
		return nil, coz.ErrKey
	}
	return a.mac(prv, cad), nil
}

// Verify implements [coz.SigAlgImpl]. It recomputes HMAC of `cad` keyed with
// the secret `pub` and compares it with `sig` in constant time.
func (a hmacAlg) Verify(pub, cad, sig coz.B64) bool {
	if len(pub) != a.size || len(sig) != a.size {
		return false
	}
	return hmac.Equal(a.mac(pub, cad), sig)
}

// init registers the HMAC algs with Coz.
func init() {
	coz.RegisterSigAlg(hmacAlg{HS256, coz.SHA256, sha256.New, 32})
	coz.RegisterSigAlg(hmacAlg{HS512, coz.SHA512, sha512.New, 64})
}
