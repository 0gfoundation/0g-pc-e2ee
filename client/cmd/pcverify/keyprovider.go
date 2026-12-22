package main

import (
	"fmt"
	"io"

	"github.com/0gfoundation/0g-pc-e2ee/client/evidence"
)

// reportKeyProvider prints where the CVM's keys come from, read from its RTMR3 boot
// events (evidence.BootFacts), and reports whether they satisfy want.
//
// With no want it is reported, not judged: nothing here has a list of KMSes to accept, so
// a reader compares the root key with the one the deployment's review names. Printed in
// full because a prefix is not what anyone should compare, with the KMS's name when it is
// one this build knows. With a want (-expect-kms-root) anything but that KMS fails, a key
// provider the log does not name included: the caller asked for the claim.
func reportKeyProvider(out io.Writer, f evidence.BootFacts, want *evidence.KMSRoot) bool {
	judged := " (not judged)"
	if want != nil {
		judged = ""
	}
	switch kp := f.KeyProvider; {
	case f.KeyProviderErr != nil:
		fmt.Fprintf(out, "  key provider     unreadable: %v\n", f.KeyProviderErr)
	case kp.Kind == "":
		fmt.Fprintf(out, "  key provider     not logged\n")
	case kp.Kind == "kms":
		fmt.Fprintf(out, "  key provider     kms, which holds this app's keys%s\n", judged)
		if kp.ID == "" {
			fmt.Fprintf(out, "  kms root key     not logged, so which KMS cannot be told\n")
		} else {
			name := evidence.KMSRootName(kp.ID)
			if name != "" {
				name = " (" + name + ")"
			}
			fmt.Fprintf(out, "  kms root key     %s%s\n", kp.ID, name)
		}
	case kp.ID != "":
		fmt.Fprintf(out, "  key provider     %s, id %s\n", kp.Kind, kp.ID)
	default:
		fmt.Fprintf(out, "  key provider     %s\n", kp.Kind)
	}
	if f.KMSNode != "" {
		fmt.Fprintf(out, "  kms node         %s (the KMS node that served the keys at boot; changes with KMS upgrades)\n", f.KMSNode)
	}
	if want == nil {
		return true
	}
	if err := want.Check(f); err != nil {
		fmt.Fprintf(out, "%s kms root         not the expected %s: %v\n", mark(false), want, err)
		return false
	}
	fmt.Fprintf(out, "%s kms root         the expected %s\n", mark(true), want)
	return true
}
