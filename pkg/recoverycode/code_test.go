package recoverycode

import (
	"crypto/rand"
	"strings"
	"testing"
)

func TestGenerateCode_FormatAndUniqueness(t *testing.T) {
	t.Parallel()
	seen := make(map[string]struct{}, 2000)
	for i := 0; i < 2000; i++ {
		code, err := GenerateCode(rand.Reader)
		if err != nil {
			t.Fatalf("GenerateCode: %v", err)
		}
		if len(code) != codeRawLength+codeGroups-1 {
			t.Fatalf("code %q has unexpected length %d", code, len(code))
		}
		if code[4] != '-' || code[9] != '-' {
			t.Fatalf("code %q missing group separators", code)
		}
		for _, r := range code {
			if r == '-' {
				continue
			}
			if !strings.ContainsRune(codeAlphabet, r) {
				t.Fatalf("code %q contains rune %q outside alphabet", code, r)
			}
		}
		normalized := NormalizeCode(code)
		if _, dup := seen[normalized]; dup {
			t.Fatalf("generated duplicate code %q", code)
		}
		seen[normalized] = struct{}{}
	}
}

func TestNormalizeCode_EquivalentForms(t *testing.T) {
	t.Parallel()
	base := "K7MQ2P9X4TRE"
	forms := []string{
		"K7MQ-2P9X-4TRE",
		"k7mq-2p9x-4tre",
		"  K7MQ 2P9X 4TRE  ",
		"k7mq_2p9x_4tre",
		"K7MQ.2P9X.4TRE",
		"k7mq\t2p9x\n4tre",
	}
	for _, form := range forms {
		if got := NormalizeCode(form); got != base {
			t.Errorf("NormalizeCode(%q) = %q, want %q", form, got, base)
		}
	}
}

func TestHashCode_DeterministicAndPeppered(t *testing.T) {
	t.Parallel()
	normalized := NormalizeCode("abcd-efgh-jkmn")
	h1 := HashCode(nil, normalized)
	h2 := HashCode(nil, normalized)
	if h1 != h2 {
		t.Fatal("hash not deterministic")
	}
	if len(h1) != 64 {
		t.Fatalf("sha256 hex length = %d, want 64", len(h1))
	}
	if HashCode([]byte("server-pepper"), normalized) == h1 {
		t.Fatal("pepper did not change the hash")
	}
	if HashCode(nil, "different") == h1 {
		t.Fatal("different codes hashed equal")
	}
}

func TestCodeSuffix(t *testing.T) {
	t.Parallel()
	if got := CodeSuffix("K7MQ-2P9X-4TRE", 4); got != "4TRE" {
		t.Fatalf("suffix = %q", got)
	}
}

func TestValidateBatchSize(t *testing.T) {
	t.Parallel()
	cases := []struct {
		in      int
		want    int
		wantErr bool
	}{
		{0, DefaultBatchSize, false},
		{1, 1, false},
		{10000, 10000, false},
		{MaxBatchSize, MaxBatchSize, false},
		{-1, 0, true},
		{MaxBatchSize + 1, 0, true},
	}
	for _, tc := range cases {
		got, err := validateBatchSize(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("validateBatchSize(%d) expected error", tc.in)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("validateBatchSize(%d) = (%d,%v), want (%d,nil)", tc.in, got, err, tc.want)
		}
	}
}
