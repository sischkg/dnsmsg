package dnsmsg

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"testing"
)

func TestRecordNSECCovers(t *testing.T) {
	// NSEC chain of example.com.: example.com. < a. < b. < z. (canonical order),
	// the last one wrapping back to the apex.
	owners := []string{"example.com.", "a.example.com.", "b.example.com.", "z.example.com."}
	nexts := []string{"a.example.com.", "b.example.com.", "z.example.com.", "example.com."}

	rec := func(next string) RecordNSEC {
		return RecordNSEC{NextDomainName: testDomainName(t, next)}
	}

	tests := []struct {
		ownerIdx int
		name     string
		want     bool
	}{
		{1, "aa.example.com.", true},   // a < aa < b
		{1, "a.example.com.", false},   // equals owner -> match, not cover
		{1, "b.example.com.", false},   // equals next
		{1, "z.example.com.", false},   // outside (a, b)
		{0, "0.example.com.", true}, // example.com. < 0.example.com. < a. (label '0' < 'a')
		{3, "zz.example.com.", true},   // wrap: zz > z
		{3, "a.example.com.", false},   // wrap does not cover a (its own NSEC does)
		{2, "c.example.com.", true},    // b < c < z
	}

	for _, tt := range tests {
		owner := testDomainName(t, owners[tt.ownerIdx])
		n := rec(nexts[tt.ownerIdx])
		if got := n.Covers(owner, testDomainName(t, tt.name)); got != tt.want {
			t.Errorf("NSEC(owner=%s,next=%s).Covers(%s) = %v, want %v",
				owners[tt.ownerIdx], nexts[tt.ownerIdx], tt.name, got, tt.want)
		}
	}
}

func TestRecordNSECHasType(t *testing.T) {
	n := RecordNSEC{Types: []ResourceType{TYPE_A, TYPE_RRSIG, TYPE_NSEC}}
	for _, tc := range []struct {
		t    ResourceType
		want bool
	}{
		{TYPE_A, true},
		{TYPE_NSEC, true},
		{TYPE_AAAA, false},
		{TYPE_MX, false},
	} {
		if got := n.HasType(tc.t); got != tc.want {
			t.Errorf("HasType(%v) = %v, want %v", tc.t, got, tc.want)
		}
	}
}

func TestRecordNSEC3CoversHashAndMatchesHash(t *testing.T) {
	// Ordinary interval (0x20, 0x40).
	ord := RecordNSEC3{NextHashedName: []byte{0x40}}
	owner := []byte{0x20}
	for _, tc := range []struct {
		hash []byte
		want bool
	}{
		{[]byte{0x30}, true},
		{[]byte{0x10}, false},
		{[]byte{0x20}, false}, // equals owner
		{[]byte{0x40}, false}, // equals next
		{[]byte{0x50}, false},
	} {
		if got := ord.CoversHash(owner, tc.hash); got != tc.want {
			t.Errorf("ordinary CoversHash(%x) = %v, want %v", tc.hash, got, tc.want)
		}
	}

	// Wrap-around interval: owner 0x40, next 0x20 (the last NSEC3 of the chain).
	wrap := RecordNSEC3{NextHashedName: []byte{0x20}}
	wrapOwner := []byte{0x40}
	for _, tc := range []struct {
		hash []byte
		want bool
	}{
		{[]byte{0x50}, true},  // above owner
		{[]byte{0x10}, true},  // below next
		{[]byte{0x30}, false}, // between next and owner
		{[]byte{0x40}, false}, // equals owner
		{[]byte{0x20}, false}, // equals next
	} {
		if got := wrap.CoversHash(wrapOwner, tc.hash); got != tc.want {
			t.Errorf("wrap CoversHash(%x) = %v, want %v", tc.hash, got, tc.want)
		}
	}

	if !ord.MatchesHash([]byte{0x20}, []byte{0x20}) {
		t.Error("MatchesHash of equal hashes = false, want true")
	}
	if ord.MatchesHash([]byte{0x20}, []byte{0x21}) {
		t.Error("MatchesHash of different hashes = true, want false")
	}
}

func TestRecordNSEC3HasType(t *testing.T) {
	n := RecordNSEC3{Types: []ResourceType{TYPE_A, TYPE_RRSIG}}
	if !n.HasType(TYPE_A) || n.HasType(TYPE_AAAA) {
		t.Error("RecordNSEC3.HasType mismatch")
	}
}

func TestRecordNSEC3CoversMatchesByName(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey() error = %v", err)
	}

	z := buildNSEC3Zone(t)
	origin := testDomainName(t, "example.com.")
	salt := []byte{0x01, 0x02}
	const iterations = 1

	records, err := z.SignNSEC3(privateKey, 8, 12345, origin,
		1700000000, 1800000000, HashAlgorithmSHA1, 0, iterations, salt)
	if err != nil {
		t.Fatalf("SignNSEC3() error = %v", err)
	}
	nsec3s := map[string]RecordNSEC3{}
	for _, rr := range records {
		if rr.Type == TYPE_NSEC3 {
			nsec3s[rr.Name.String()] = rr.RData.(RecordNSEC3)
		}
	}

	present := testDomainName(t, "www.example.com.")
	absent := testDomainName(t, "nope.example.com.")

	// Matches: the NSEC3 owned by hash(www) matches "www" via the name-level
	// API (it hashes with the record's own parameters and decodes the owner).
	presentHash, err := NSEC3Hash(present, HashAlgorithmSHA1, iterations, salt)
	if err != nil {
		t.Fatal(err)
	}
	presentOwner, err := NSEC3OwnerName(presentHash, origin)
	if err != nil {
		t.Fatal(err)
	}
	matchRec, found := nsec3s[presentOwner.String()]
	if !found {
		t.Fatalf("no signed NSEC3 at hash(www) owner %s", presentOwner)
	}
	if ok, err := matchRec.Matches(presentOwner, present); err != nil || !ok {
		t.Errorf("Matches(www) = (%v, %v), want (true, nil)", ok, err)
	}
	if ok, err := matchRec.Matches(presentOwner, absent); err != nil || ok {
		t.Errorf("Matches(absent) = (%v, %v), want (false, nil)", ok, err)
	}

	// Covers: the NSEC3 interval that covers the absent name, found via the
	// zone, covers it through the name-level API too.
	absentHash, err := NSEC3Hash(absent, HashAlgorithmSHA1, iterations, salt)
	if err != nil {
		t.Fatal(err)
	}
	coverOwner, _, ok := z.NSEC3Cover(absentHash, iterations, salt)
	if !ok {
		t.Fatal("NSEC3Cover(absent) ok = false, want true")
	}
	coverRec := nsec3s[coverOwner.String()]
	if ok, err := coverRec.Covers(coverOwner, absent); err != nil || !ok {
		t.Errorf("Covers(absent) = (%v, %v), want (true, nil)", ok, err)
	}
	// The covering NSEC3 does not cover the present name (it matches elsewhere).
	if ok, err := coverRec.Covers(coverOwner, present); err != nil || ok {
		t.Errorf("Covers(present) = (%v, %v), want (false, nil)", ok, err)
	}

	// An unsupported hash algorithm is an error.
	bad := RecordNSEC3{HashAlgorithm: 2, Iterations: iterations, Salt: salt}
	if _, err := bad.Covers(coverOwner, absent); err == nil {
		t.Error("Covers() with unsupported hash algorithm error = nil, want an error")
	}
}

func TestZoneNSEC3CoverAndMatch(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey() error = %v", err)
	}

	z := buildNSEC3Zone(t)
	origin := testDomainName(t, "example.com.")
	salt := []byte{0x0a, 0x0b}
	const iterations = 1

	records, err := z.SignNSEC3(privateKey, 8, 12345, origin,
		1700000000, 1800000000, HashAlgorithmSHA1, 0, iterations, salt)
	if err != nil {
		t.Fatalf("SignNSEC3() error = %v", err)
	}

	// Collect the signed NSEC3 RRs by owner name.
	nsec3s := map[string]RecordNSEC3{}
	for _, rr := range records {
		if rr.Type == TYPE_NSEC3 {
			nsec3s[rr.Name.String()] = rr.RData.(RecordNSEC3)
		}
	}

	// Match: www.example.com. exists in the zone, so its hash matches an NSEC3.
	www := testDomainName(t, "www.example.com.")
	wwwHash, err := NSEC3Hash(www, HashAlgorithmSHA1, iterations, salt)
	if err != nil {
		t.Fatal(err)
	}
	owner, ok := z.NSEC3Match(wwwHash, iterations, salt)
	if !ok {
		t.Fatal("NSEC3Match(www) ok = false, want true")
	}
	if _, found := nsec3s[owner.String()]; !found {
		t.Errorf("NSEC3Match owner %s is not a signed NSEC3 owner", owner)
	}
	wantOwner, _ := NSEC3OwnerName(wwwHash, origin)
	if !owner.Equal(wantOwner) {
		t.Errorf("NSEC3Match owner = %s, want %s", owner, wantOwner)
	}

	// Cover: an absent name is covered by some NSEC3 interval.
	absent := testDomainName(t, "doesnotexist.example.com.")
	absentHash, err := NSEC3Hash(absent, HashAlgorithmSHA1, iterations, salt)
	if err != nil {
		t.Fatal(err)
	}
	// It must not match any owner.
	if _, ok := z.NSEC3Match(absentHash, iterations, salt); ok {
		t.Fatal("NSEC3Match(absent) ok = true, want false")
	}
	coverOwner, nextHash, ok := z.NSEC3Cover(absentHash, iterations, salt)
	if !ok {
		t.Fatal("NSEC3Cover(absent) ok = false, want true")
	}
	// Cross-check with the signed NSEC3 record at that owner.
	nsec3, found := nsec3s[coverOwner.String()]
	if !found {
		t.Fatalf("NSEC3Cover owner %s is not a signed NSEC3 owner", coverOwner)
	}
	if !bytes.Equal(nsec3.NextHashedName, nextHash) {
		t.Errorf("NSEC3Cover nextHash = %x, want %x", nextHash, nsec3.NextHashedName)
	}
	coverOwnerHash, err := NSEC3HashFromOwnerName(coverOwner)
	if err != nil {
		t.Fatal(err)
	}
	if !nsec3.CoversHash(coverOwnerHash, absentHash) {
		t.Errorf("signed NSEC3 at %s does not cover the absent hash", coverOwner)
	}
}
