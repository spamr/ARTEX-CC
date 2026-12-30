package api

import (
	"context"
	"slices"
	"testing"
)

type mintedStore struct {
	mockStore
	asked []string
}

func (m *mintedStore) OOBHostMinted(ctx context.Context, taskID int64, host string) (bool, error) {
	m.asked = append(m.asked, host)
	return m.mockStore.OOBHostMinted(ctx, taskID, host)
}

func TestShellGateMintedHosts(t *testing.T) {
	const minted = "c23b2la0kl1krjcrdj10cndmnioyyyyyn.kiosk.example"
	for cmd, allowed := range map[string]bool{
		"curl http://in.htb/ -d 'u=http://" + minted + "/'":                  true,
		"curl http://" + minted + "/":                                        true,
		"curl http://C23B2LA0KL1KRJCRDJ10CNDMNIOYYYYYN.kiosk.example/":       true,
		"echo " + minted + " | xargs -I{} curl http://{}/":                   true,
		"curl http://c23b2la0kl1krjcrdj10cndmnioyyyyyn.kİosk.example/":       false,
		"curl c23b2la0kl1krjcrdj10cndmnioyyyyyn.Kİosk.example":               false,
		"echo c23b2la0kl1krjcrdj10cndmnioyyyyyn.kİosk.example | xargs curl":  false,
		"T=c23b2la0kl1krjcrdj10cndmnioyyyyyn.kİosk.example; curl http://$T/": false,
		"curl http://out.test/ http://" + minted + "/":                       false,
		"curl http://c23b2la0kl1krjcrdj10cndmnioyyyyyn.out.test/":            false,
	} {
		s := &mintedStore{mockStore: mockStore{inScope: []string{"in.htb"}, oobMintedHosts: []string{minted}}}
		msg, _, err := checkCommand(t.Context(), s, 1, cmd, Workspace{})
		if err != nil || (msg == "") != allowed {
			t.Errorf("%s: allowed %v, want %v (%v) %s", cmd, msg == "", allowed, err, msg)
		}
		if i := slices.IndexFunc(s.asked, func(h string) bool {
			return slices.ContainsFunc([]rune(h), func(r rune) bool { return r > 127 })
		}); i >= 0 {
			t.Errorf("%s: asked for %q, not in its ASCII form", cmd, s.asked[i])
		}
	}
}
