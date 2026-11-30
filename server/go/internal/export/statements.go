package export

import "github.com/salmonization/shyake/lib/go/shyake"

// checkStatements runs the chain checks of SPEC.md §14.3 step 4 on the
// statements of an account record (import check 3).
func checkStatements(
	a shyake.Address, sts []*shyake.ReplacementStatement, id, rec shyake.DSAPublicKey,
) error {
	if len(sts) > shyake.MaxStatements {
		return shyake.ErrChain
	}
	if len(sts) == 0 {
		return nil
	}
	seen := map[shyake.Fingerprint]bool{sts[0].OldFingerprint: true}
	seenKey := map[shyake.DSAPublicKey]bool{}
	for i, st := range sts {
		if st.Address != a {
			return shyake.ErrChain
		}
		if i > 0 {
			if st.OldFingerprint != sts[i-1].NewFingerprint() {
				return shyake.ErrChain
			}
			if err := st.Verify(sts[i-1].NewRecoveryKey); err != nil {
				return err
			}
		}
		fp := st.NewFingerprint()
		if seen[fp] || seenKey[st.NewIdentityKey] {
			return shyake.ErrChain
		}
		seen[fp], seenKey[st.NewIdentityKey] = true, true
	}
	last := sts[len(sts)-1]
	if last.NewIdentityKey != id || last.NewRecoveryKey != rec {
		return shyake.ErrChain
	}
	return nil
}
