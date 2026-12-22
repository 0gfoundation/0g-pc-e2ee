package evidence

// bootfacts.go reads what the guest wrote into RTMR3 about the CVM itself before
// system-ready: which app and instance it is, and where its keys come from.
//
// WHY THE KEY PROVIDER. A CVM with kms_enabled gets its app keys from a KMS at boot:
// the disk key, the key that decrypts its encrypted env, and every key dstack derives
// for it (GetKey). A broker's response-signing key is one of those, so whoever holds
// the KMS's root holds the provider's signer. The compose does not say which KMS that
// is, and neither does a V1 mr_config_id; the guest does, in the key-provider event:
// for a KMS, its id is the KMS's root CA public key (dstack-util system_setup.rs,
// KeyProvider::Kms { pubkey }), which stays the same across KMS upgrades because new
// KMS nodes are onboarded with the existing root keys. Read from a log that replayed
// to the verified quote's RTMR3, it is as good as the quote.
//
// WHAT IS NOT JUDGED HERE. Nothing compares the key provider to an approved list yet;
// it is reported so a reviewer can name it, and a caller that knows which KMS to expect
// can check it (kmsroot.go). Which KMSes to accept is a registry question for later.

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
)

// evMrKMS is dstack 0.5's record of the KMS node that served this boot's keys: the
// mr_aggregated of that node's own attestation, taken from its RA-TLS certificate
// (dstack-util system_setup.rs, request_app_keys_from_kms_url). dstack 0.6 logs none.
const evMrKMS = "mr-kms"

// KeyProvider is where a CVM's app keys come from, as its guest logged it at boot.
type KeyProvider struct {
	// Kind is the provider's kind as a V3 mr_config document names it: kms, local,
	// tpm or none.
	Kind string
	// ID is the event's id, hex, as logged. For a KMS it is the KMS's root CA public
	// key (a DER SubjectPublicKeyInfo); empty for kinds that have none.
	ID string
}

// BootFacts is what the guest logged about the CVM before system-ready. Every field is
// empty when the log does not carry it.
type BootFacts struct {
	AppID, InstanceID string
	KeyProvider       KeyProvider
	// KeyProviderErr is set when the key-provider event is there but is not one this
	// reader can parse; KeyProvider is then empty.
	KeyProviderErr error
	// KMSNode is the mr-kms event, hex: the measurement of the KMS node that served the
	// keys at this boot. Unlike KeyProvider.ID it changes when the KMS is upgraded, and
	// may differ between the nodes of one KMS.
	KMSNode string
}

// BootFactsOf reads the boot facts out of a /v1/quote reply (or evidence quote.json)
// once its event log replays to rtmr3 — the VERIFIED quote's RTMR3. The error is
// replayRTMR3's: ErrNoEventLog when there is no log, anything else a log that is not
// this CVM's.
func BootFactsOf(reply []byte, rtmr3 [RTMRLen]byte) (BootFacts, error) {
	log, err := replayRTMR3(reply, rtmr3)
	if err != nil {
		return BootFacts{}, err
	}
	return bootFactsFrom(log), nil
}

// bootFactsFrom reads the boot facts from a replayed log. It never fails: a fact this
// reader cannot parse is left empty (the key provider's reason in KeyProviderErr), so
// callers that only report can use it on any log that replayed.
func bootFactsFrom(log []rtmr3Entry) BootFacts {
	var f BootFacts
	seenKeyProvider := false
	for _, e := range log {
		switch e.Event {
		case systemReady:
			return f
		case evAppID:
			f.AppID = hex.EncodeToString(e.payload)
		case evInstanceID:
			f.InstanceID = hex.EncodeToString(e.payload)
		case evKeyProvider:
			// The guest writes one. With two, one of them is not the guest's, and nothing
			// here can say which.
			if seenKeyProvider {
				f.KeyProvider, f.KeyProviderErr = KeyProvider{}, errors.New("the event log carries it twice before system-ready")
				continue
			}
			seenKeyProvider = true
			f.KeyProvider, f.KeyProviderErr = parseKeyProvider(e.payload)
		case evMrKMS:
			f.KMSNode = hex.EncodeToString(e.payload)
		}
	}
	return f
}

// parseKeyProvider reads a key-provider event's payload: JSON {"name", "id"}, the name
// one dstack defines and the id hex.
func parseKeyProvider(payload []byte) (KeyProvider, error) {
	var kp struct {
		Name string `json:"name"`
		ID   string `json:"id"`
	}
	if err := json.Unmarshal(payload, &kp); err != nil {
		return KeyProvider{}, fmt.Errorf("the key-provider event is not JSON: %v", err)
	}
	kind, ok := keyProviderKinds[kp.Name]
	if !ok {
		return KeyProvider{}, fmt.Errorf("the key-provider event names %q, a provider this reader does not know", kp.Name)
	}
	if _, err := hex.DecodeString(kp.ID); err != nil {
		return KeyProvider{}, fmt.Errorf("the key-provider event's id is not hex: %v", err)
	}
	// The document a V3 mr_config_id commits to carries the id exactly as logged, so the
	// case is kept; only a reader comparing ids should fold it.
	return KeyProvider{Kind: kind, ID: kp.ID}, nil
}
