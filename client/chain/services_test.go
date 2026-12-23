package chain

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func svcProvider(i int) string { return fmt.Sprintf("0x%040x", i+1) }

// encodeServices is a getAllServices return: each of structs is an encodeService, whose
// leading offset word is dropped.
func encodeServices(total int, structs ...[]byte) []byte {
	word := func(n int) []byte { w := make([]byte, 32); binary.BigEndian.PutUint64(w[24:], uint64(n)); return w }
	out := append(word(64), word(total)...)
	out = append(out, word(len(structs))...)
	at := 32 * len(structs)
	for _, s := range structs {
		out = append(out, word(at)...)
		at += len(s) - 32
	}
	for _, s := range structs {
		out = append(out, s[32:]...)
	}
	return out
}

// svcServer answers eth_call for getAllServices(offset, limit) with page's return.
func svcServer(t *testing.T, page func(offset, limit int) []byte) *OnChainRegistry {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Params []json.RawMessage `json:"params"`
		}
		var call struct {
			Data  string `json:"data"`
			Input string `json:"input"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || len(req.Params) == 0 {
			t.Errorf("bad request: %v", err)
			return
		}
		_ = json.Unmarshal(req.Params[0], &call)
		data := strings.TrimPrefix(call.Data+call.Input, "0x")
		if len(data) != 8+128 || data[:8] != getAllServicesSelector {
			t.Errorf("calldata %q", data)
			return
		}
		arg := func(s string) int { n, _ := new(big.Int).SetString(s, 16); return int(n.Int64()) }
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":"0x` + hex.EncodeToString(page(arg(data[8:72]), arg(data[72:]))) + `"}`))
	}))
	t.Cleanup(srv.Close)
	reg, err := NewOnChainRegistry(Config{RPCURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	return reg
}

// Every service is listed, over as many pages as it takes, with the fields ServiceInfo
// reads for one of them.
func TestServices_ListsEveryPage(t *testing.T) {
	for _, n := range []int{0, 1, servicesPage, 2*servicesPage + 1} {
		structs := make([][]byte, n)
		for i := range structs {
			verifiability := "TeeML"
			if i%3 == 0 {
				verifiability = VerifiabilitySPML
			}
			structs[i] = encodeService(svcProvider(i), "chatbot", fmt.Sprintf("https://p%d.example", i), "0G-AI/0GM", verifiability,
				`{"a":1}`, 1, 2, 3, vfSigner, i%2 == 0)
		}
		calls := 0
		reg := svcServer(t, func(offset, limit int) []byte {
			calls++
			return encodeServices(n, structs[offset:min(offset+limit, n)]...)
		})
		got, err := reg.Services(context.Background())
		if err != nil || len(got) != n || calls != max(1, (n+servicesPage-1)/servicesPage) {
			t.Fatalf("n=%d: %d services in %d calls, %v", n, len(got), calls, err)
		}
		for i, s := range got {
			if s.Provider != svcProvider(i) || s.URL != fmt.Sprintf("https://p%d.example", i) || s.Signer != vfSigner ||
				s.Acknowledged != (i%2 == 0) || GPUOutsideTEE(s.Verifiability) != (i%3 == 0) {
				t.Errorf("n=%d: service %d = %+v", n, i, s)
			}
		}
	}
}

// Anybody can register a service, with strings that make a page too large to read. The
// others are listed all the same.
func TestServices_PastOversizedOnes(t *testing.T) {
	const n = 12
	structs := make([][]byte, n)
	for i := range structs {
		info := ""
		if i%4 == 1 {
			info = strings.Repeat("x", maxRPCBodyBytes/2*9/10)
		}
		structs[i] = encodeService(svcProvider(i), "chatbot", "https://p.example", "m", "TeeML", info, 1, 2, 3, vfSigner, true)
	}
	reg := svcServer(t, func(offset, limit int) []byte {
		return encodeServices(n, structs[offset:min(offset+limit, n)]...)
	})
	if got, err := reg.Services(context.Background()); err != nil || len(got) != n {
		t.Errorf("listed %d, %v; want %d", len(got), err, n)
	}
}

// A node that does not answer is not asked for ever smaller pages.
func TestServices_NodeDown(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srv.Close()
	reg, err := NewOnChainRegistry(Config{RPCURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := reg.Services(context.Background()); err == nil || calls != rpcAttempts {
		t.Errorf("listed %v, %v after %d calls, want an error after %d", got, err, calls, rpcAttempts)
	}
}

// A part of the list is never handed out as the whole.
func TestServices_AllOrAnError(t *testing.T) {
	one := encodeService(vfProvider, "chatbot", "https://p.example", "m", "TeeML", "", 1, 2, 3, vfSigner, true)
	whole := encodeServices(1, one)
	huge := func(at int) []byte { // a word that no offset or length can be
		b := append([]byte(nil), whole...)
		for i := range 32 {
			b[at+i] = 0xff
		}
		return b
	}
	big64 := func(at int) []byte { // one that wraps around when added to
		b := append([]byte(nil), whole...)
		binary.BigEndian.PutUint64(b[at+24:], ^uint64(0)-16)
		return b
	}
	for name, page := range map[string]func(offset, limit int) []byte{
		"the total is never reached":  func(offset, _ int) []byte { return encodeServices(3, [][]byte{one, one}[min(offset, 2):]...) },
		"the list changed meanwhile":  func(offset, _ int) []byte { return encodeServices(3-min(offset, 1), one) },
		"no answer":                   func(int, int) []byte { return nil },
		"cut short":                   func(int, int) []byte { return whole[:len(whole)-65] },
		"array offset out of range":   func(int, int) []byte { return huge(0) },
		"array offset wraps":          func(int, int) []byte { return big64(0) },
		"total out of range":          func(int, int) []byte { return huge(32) },
		"array length out of range":   func(int, int) []byte { return big64(64) },
		"element offset out of range": func(int, int) []byte { return huge(96) },
		"element offset wraps":        func(int, int) []byte { return big64(96) },
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := svcServer(t, page).Services(context.Background()); err == nil {
				t.Errorf("listed %+v", got)
			}
		})
	}
}
