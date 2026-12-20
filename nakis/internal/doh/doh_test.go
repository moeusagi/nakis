package doh

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestQueryPreservesExistingURLQueryAndCaches(t *testing.T) {
	var queries atomic.Int32
	var sawFoo atomic.Bool
	var bad atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/dns-query" {
			http.NotFound(w, r)
			return
		}
		if r.URL.Query().Get("foo") == "bar" && r.URL.Query().Get("x") == "1" {
			sawFoo.Store(true)
		}
		dnsParam := r.URL.Query().Get("dns")
		msg, err := base64.RawURLEncoding.DecodeString(dnsParam)
		if err != nil {
			bad.Store(true)
			http.Error(w, "bad dns", http.StatusBadRequest)
			return
		}
		var p dnsmessage.Parser
		h, err := p.Start(msg)
		if err != nil {
			bad.Store(true)
			http.Error(w, "bad message", http.StatusBadRequest)
			return
		}
		q, err := p.Question()
		if err != nil {
			bad.Store(true)
			http.Error(w, "bad question", http.StatusBadRequest)
			return
		}
		queries.Add(1)
		if q.Name.String() != "nakis-test.example." || q.Class != dnsmessage.ClassINET {
			bad.Store(true)
		}
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
			ID: h.ID, Response: true, RecursionDesired: true, RecursionAvailable: true,
		})
		if err := b.StartQuestions(); err != nil {
			bad.Store(true)
		}
		if err := b.Question(q); err != nil {
			bad.Store(true)
		}
		if q.Type == dnsmessage.TypeA {
			if err := b.StartAnswers(); err != nil {
				bad.Store(true)
			}
			rh := dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 120}
			if err := b.AResource(rh, dnsmessage.AResource{A: [4]byte{1, 2, 3, 4}}); err != nil {
				bad.Store(true)
			}
		}
		resp, err := b.Finish()
		if err != nil {
			bad.Store(true)
			http.Error(w, "finish", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(resp)
	}))
	defer srv.Close()

	r := New([]string{srv.URL + "/dns-query?foo=bar&x=1"})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ips, err := r.Lookup(ctx, "Nakis-Test.Example.")
	if err != nil {
		t.Fatal(err)
	}
	if len(ips) != 1 || ips[0].String() != "1.2.3.4" {
		t.Fatalf("ips = %v", ips)
	}
	if !sawFoo.Load() {
		t.Fatal("existing query parameters were dropped from the DoH URL")
	}
	if bad.Load() {
		t.Fatal("server observed a malformed DoH request")
	}
	first := queries.Load()
	if first < 1 || first > 2 {
		t.Fatalf("queries = %d, want 1-2 (A + AAAA)", first)
	}

	ips, err = r.Lookup(ctx, "nakis-test.example")
	if err != nil || len(ips) != 1 || ips[0].String() != "1.2.3.4" {
		t.Fatalf("cached lookup = %v %v", ips, err)
	}
	if got := queries.Load(); got != first {
		t.Fatalf("cache miss: queries %d -> %d", first, got)
	}
}

func TestLookupIPLiteralDoesNotQueryNetwork(t *testing.T) {
	r := New([]string{"https://127.0.0.1:1/dns-query"})
	ips, err := r.Lookup(context.Background(), "2001:db8::1")
	if err != nil || len(ips) != 1 || ips[0].String() != "2001:db8::1" {
		t.Fatalf("literal lookup = %v %v", ips, err)
	}
}
