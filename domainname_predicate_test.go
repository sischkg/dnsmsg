package dnsmsg

import (
	"strings"
	"testing"
)

func TestDomainNameIsSubdomainOf(t *testing.T) {
	tests := []struct {
		name     string
		ancestor string
		want     bool
	}{
		{"www.example.com.", "example.com.", true},
		{"example.com.", "example.com.", true},   // equal counts as subdomain
		{"example.com.", "com.", true},
		{"a.b.example.com.", "example.com.", true},
		{"WWW.Example.COM.", "example.com.", true}, // case insensitive
		{"www.example.com.", "WWW.EXAMPLE.COM.", true},
		{"example.com.", "www.example.com.", false}, // ancestor longer
		{"example.org.", "example.com.", false},
		{"notexample.com.", "example.com.", false}, // label boundary
		{"example.com.", ".", true},                // everything is under root
		{".", ".", true},
		{"com.", "example.com.", false},
	}

	for _, tt := range tests {
		d := testDomainName(t, tt.name)
		ancestor := testDomainName(t, tt.ancestor)
		if got := d.IsSubdomainOf(ancestor); got != tt.want {
			t.Errorf("%q.IsSubdomainOf(%q) = %v, want %v", tt.name, tt.ancestor, got, tt.want)
		}
	}
}

func TestDomainNameWildcardName(t *testing.T) {
	tests := []struct {
		name string
		want string
	}{
		{"example.com.", "*.example.com."},
		{"com.", "*.com."},
		{".", "*."},
		{"a.b.c.", "*.a.b.c."},
	}

	for _, tt := range tests {
		d := testDomainName(t, tt.name)
		wc, err := d.WildcardName()
		if err != nil {
			t.Errorf("%q.WildcardName() error = %v", tt.name, err)
			continue
		}
		got := wc.String()
		if got != tt.want {
			t.Errorf("%q.WildcardName() = %q, want %q", tt.name, got, tt.want)
		}
		// The wildcard is a subdomain of its parent.
		if !wc.IsSubdomainOf(d) {
			t.Errorf("%q is not a subdomain of %q", got, tt.name)
		}
	}
}

func TestDomainNameWildcardNameTooLong(t *testing.T) {
	// A name of 254 octets (Size): prepending "*" (2 octets) exceeds 255.
	l63 := strings.Repeat("a", 63)
	l60 := strings.Repeat("b", 60)
	long := testDomainName(t, l63+"."+l63+"."+l63+"."+l60+".")
	if long.Size() != 254 {
		t.Fatalf("test name Size() = %d, want 254", long.Size())
	}
	if _, err := long.WildcardName(); err == nil {
		t.Error("WildcardName() on a 254-octet name error = nil, want an error")
	}
}
