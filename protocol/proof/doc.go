// Package proof defines the §8 response-signature contract shared by the broker
// (which signs) and the client (which verifies), byte-for-byte per SPEC.md.
//
// It holds the versioned signed-text format ("<scheme>:<reqH>:<respH>"), the
// injective §8 binding (BindingHash = sha256(sha256(aad)‖sha256(ct))), the
// non-stream and streaming text builders (SignedTextE2EE / SignedTextE2EEStream /
// StreamBinder), and the fail-closed verifier (ChatSignature.VerifyE2EE[Stream]).
//
// The binding is assembled in exactly one place so the bytes cannot drift: the
// broker imports the SignedText* builders to sign, and the client calls the same
// code to recompute and verify. secp256k1/keccak recovery is injected via
// RecoverFunc, keeping this package dependency-light and portable.
//
// Every builder and verifier here computes the AAD of the envelopes it is
// given, and applies no profile's rules. On the tool profile, whose size bound
// keeps that computation cheap, pass only messages that have passed a bounded
// check run by the caller: its own sealer, wire.OpenRequestFor, the response
// opener, wire.CheckToolRequest or wire.MatchToolResponse (SPEC §7.8).
//
// Those bind ciphertext, so only the party that sealed the request can check
// them. The content signature (SPEC §8.3) binds the plaintext instead, for an
// outside party: ContentRequestHash and ContentResponseHasher build it at the
// broker, ContentProof.Verify checks it, and ContentProofID is what a person
// keeps.
package proof
