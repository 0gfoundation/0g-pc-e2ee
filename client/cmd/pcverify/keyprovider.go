package main

import (
	"fmt"
	"io"

	"github.com/0gfoundation/0g-pc-e2ee/client/evidence"
)

// reportKeyProvider prints where the CVM's keys come from, read from its RTMR3 boot
// events (evidence.BootFacts). It is reported, not judged: nothing here has a list of
// KMSes to accept, so a reader compares the root key with the one the deployment's
// review names. Printed in full because a prefix is not what anyone should compare.
func reportKeyProvider(out io.Writer, f evidence.BootFacts) {
	switch kp := f.KeyProvider; {
	case f.KeyProviderErr != nil:
		fmt.Fprintf(out, "  key provider     unreadable: %v\n", f.KeyProviderErr)
	case kp.Kind == "":
		fmt.Fprintf(out, "  key provider     not logged\n")
	case kp.Kind == "kms":
		fmt.Fprintf(out, "  key provider     kms, which holds this app's keys (not judged)\n")
		if kp.ID == "" {
			fmt.Fprintf(out, "  kms root key     not logged, so which KMS cannot be told\n")
		} else {
			fmt.Fprintf(out, "  kms root key     %s\n", kp.ID)
		}
	case kp.ID != "":
		fmt.Fprintf(out, "  key provider     %s, id %s\n", kp.Kind, kp.ID)
	default:
		fmt.Fprintf(out, "  key provider     %s\n", kp.Kind)
	}
	if f.KMSNode != "" {
		fmt.Fprintf(out, "  kms node         %s (the KMS node that served the keys at boot; changes with KMS upgrades)\n", f.KMSNode)
	}
}
