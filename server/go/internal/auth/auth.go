// SPEC.md §9.3.
package auth

import "github.com/salmonization/shyake/lib/go/shyake"

// Signer is the address and key of a request whose signature passed Verify
// (SPEC.md §9.3 check 3).
type Signer struct {
	addr shyake.Address
	key  shyake.DSAPublicKey
}

// Verify checks the signature of r with pub (SPEC.md §9.3 check 3).
func Verify(pub shyake.DSAPublicKey, r *shyake.Request, sig []byte) (Signer, error) {
	if err := shyake.VerifyRequest(pub, r, sig); err != nil {
		return Signer{}, err
	}
	return Signer{r.Address, pub}, nil
}

func (s Signer) Address() shyake.Address { return s.addr }

func (s Signer) Key() shyake.DSAPublicKey { return s.key }
