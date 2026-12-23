// Package oobtest is a stand-in for an interactsh server in tests. It follows
// v1.4.1 on its own terms and shares no constant with package oob, so a client
// that drifts from the protocol fails against it.
package oobtest

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// Domain is the domain the server answers for.
const Domain = "oob.example.test"

// What pkg/server/util.go in interactsh v1.4.1 accepts as a correlation label:
// 20 characters of an xid, then 13 of zbase32.
const (
	idLength     = 20
	labelLength  = 33
	xidChars     = "0123456789abcdefghijklmnopqrstuv"
	zbase32Chars = "ybndrfg8ejkmcpqxot1uwisza345h769"
)

// Interaction is a callback as the server reports it.
type Interaction struct {
	Protocol      string    `json:"protocol"`
	UniqueID      string    `json:"unique-id"`
	FullID        string    `json:"full-id"`
	QType         string    `json:"q-type,omitempty"`
	RawRequest    string    `json:"raw-request,omitempty"`
	SMTPFrom      string    `json:"smtp-from,omitempty"`
	RemoteAddress string    `json:"remote-address"`
	Timestamp     time.Time `json:"timestamp"`
}

// Server speaks the interactsh client protocol.
type Server struct {
	*httptest.Server
	token string

	// PollStatus, when set, answers every poll with it and echoes the query, as
	// a misbehaving proxy might. BadKey seals the AES key wrongly. TLDData is
	// sent after the aes_key, as with -wildcard. Reply, when set, sends a poll
	// reply in place of a plain write, to break it off or slow it down.
	PollStatus int
	BadKey     bool
	TLDData    string
	Reply      func(w http.ResponseWriter, r *http.Request, body []byte)
	// Registering, when set, answers a registration the server has taken.
	Registering func(w http.ResponseWriter)

	mu      sync.Mutex
	clients map[string]*client
}

type client struct {
	secret string
	pub    *rsa.PublicKey
	aesKey []byte
	queued []string
}

// New starts a server for the length of the test. An empty token asks for none.
func New(t testing.TB, token string) *Server {
	t.Helper()
	s := &Server{token: token, clients: map[string]*client{}}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /register", s.register)
	mux.HandleFunc("GET /poll", s.poll)
	mux.HandleFunc("POST /deregister", s.deregister)
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.token != "" && r.Header.Get("Authorization") != s.token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(s.Close)
	return s
}

func jsonError(w http.ResponseWriter, msg string) {
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func (s *Server) register(w http.ResponseWriter, r *http.Request) {
	var req struct {
		PublicKey     string `json:"public-key"`
		SecretKey     string `json:"secret-key"`
		CorrelationID string `json:"correlation-id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonError(w, "could not decode json body: "+err.Error())
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.clients[req.CorrelationID] != nil {
		jsonError(w, "could not set id and public key: correlation-id provided already exists")
		return
	}
	pemBytes, _ := base64.StdEncoding.DecodeString(req.PublicKey)
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		jsonError(w, "could not read public Key")
		return
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		jsonError(w, "could not read public Key")
		return
	}
	c := &client{secret: req.SecretKey, pub: key.(*rsa.PublicKey), aesKey: make([]byte, 32)}
	_, _ = rand.Read(c.aesKey)
	s.clients[req.CorrelationID] = c
	if s.Registering != nil {
		s.Registering(w)
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]string{"message": "registration successful"})
}

func (s *Server) poll(w http.ResponseWriter, r *http.Request) {
	if s.PollStatus != 0 {
		http.Error(w, "upstream failed for "+r.URL.RawQuery, s.PollStatus)
		return
	}
	s.mu.Lock()
	c := s.clients[r.URL.Query().Get("id")]
	if c == nil || !strings.EqualFold(c.secret, r.URL.Query().Get("secret")) {
		s.mu.Unlock()
		jsonError(w, "could not get interactions: could not get correlation-id from cache")
		return
	}
	items := c.queued
	c.queued = nil // gone, whether or not the reply arrives
	s.mu.Unlock()

	aesKey := c.aesKey
	if s.BadKey {
		aesKey = aesKey[:5]
	}
	sealed, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, c.pub, aesKey, nil)
	if err != nil {
		jsonError(w, err.Error())
		return
	}
	reply := struct {
		Data    []string `json:"data"`
		Extra   []string `json:"extra"`
		AESKey  string   `json:"aes_key"`
		TLDData []string `json:"tlddata,omitempty"`
	}{Data: items, Extra: []string{`{"protocol":"smb","raw-request":"a \"quoted\" \\ one"}`}, AESKey: base64.StdEncoding.EncodeToString(sealed)}
	if s.TLDData != "" {
		reply.TLDData = []string{s.TLDData}
	}
	body, err := json.Marshal(reply)
	if err != nil {
		jsonError(w, err.Error())
		return
	}
	if s.Reply != nil {
		s.Reply(w, r, body)
		return
	}
	_, _ = w.Write(body)
}

func (s *Server) deregister(w http.ResponseWriter, r *http.Request) {
	var req struct {
		CorrelationID string `json:"correlation-id"`
		SecretKey     string `json:"secret-key"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	s.mu.Lock()
	defer s.mu.Unlock()
	if c := s.clients[req.CorrelationID]; c == nil || c.secret != req.SecretKey {
		jsonError(w, "could not remove id")
		return
	}
	delete(s.clients, req.CorrelationID)
	_ = json.NewEncoder(w).Encode(map[string]string{"message": "deregistration successful"})
}

// Hit sends a callback to host, filling in the ids, and reports whether the
// server kept it: host needs a label the server takes for a correlation label,
// of a client that is registered.
func (s *Server) Hit(t testing.TB, host string, in Interaction) bool {
	t.Helper()
	labels := strings.Split(strings.TrimSuffix(host, "."+Domain), ".")
	label := strings.ToLower(labels[len(labels)-1])
	if !strings.HasSuffix(host, "."+Domain) || len(label) != labelLength ||
		strings.Trim(label[:idLength], xidChars) != "" || strings.Trim(label[idLength:], zbase32Chars) != "" {
		return false
	}
	in.UniqueID, in.FullID = label, strings.Join(labels, ".")
	plain, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	return s.Queue(t, label[:idLength], plain)
}

// Queue seals plain for the client registered as id, and reports whether there
// is one.
func (s *Server) Queue(t testing.TB, id string, plain []byte) bool {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.clients[id]
	if c == nil {
		return false
	}
	c.queued = append(c.queued, seal(t, c.aesKey, plain))
	return true
}

// QueueRaw queues item as it is, unsealed.
func (s *Server) QueueRaw(id, item string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clients[id].queued = append(s.clients[id].queued, item)
}

// Forget drops every registration, as a restart does.
func (s *Server) Forget() {
	s.mu.Lock()
	defer s.mu.Unlock()
	clear(s.clients)
}

// Registered reports whether id is registered.
func (s *Server) Registered(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.clients[id] != nil
}

func seal(t testing.TB, key, plain []byte) string {
	t.Helper()
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]byte, aes.BlockSize+len(plain))
	if _, err := rand.Read(out[:aes.BlockSize]); err != nil {
		t.Fatal(err)
	}
	cipher.NewCTR(block, out[:aes.BlockSize]).XORKeyStream(out[aes.BlockSize:], plain) //nolint:gosec // the IV is random, filled in above
	return base64.StdEncoding.EncodeToString(out)
}
