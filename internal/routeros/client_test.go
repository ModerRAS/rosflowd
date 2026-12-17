package routeros

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestDeleteResourceIDKeepsLiteralAsterisk(t *testing.T) {
	var gotMethod, gotURI string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod, gotURI = r.Method, r.RequestURI
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	c, err := NewClient(Options{BaseURL: srv.URL, Username: "u", Password: "p", RequestTimeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Do(context.Background(), http.MethodDelete, "/ip/route/*800000E0", nil, nil, nil); err != nil {
		t.Fatalf("DELETE returned error: %v", err)
	}
	if gotMethod != http.MethodDelete || gotURI != "/rest/ip/route/*800000E0" {
		t.Fatalf("request = %s %q, want DELETE /rest/ip/route/*800000E0 with a literal asterisk", gotMethod, gotURI)
	}
}
