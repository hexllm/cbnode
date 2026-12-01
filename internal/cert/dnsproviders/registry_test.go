package dnsproviders

import (
	"strings"
	"testing"
)

// TestRegistryHasCloudflare verifies that the only shipped provider
// (Cloudflare) is registered with its canonical name and alias. The registry
// framework is kept generic so additional providers can be re-added later by
// dropping a new file into this package.
func TestRegistryHasCloudflare(t *testing.T) {
	cases := map[string][]string{
		"cloudflare": {"cf"},
	}
	for canonical, aliases := range cases {
		if _, ok := Get(canonical); !ok {
			t.Errorf("provider %q not registered", canonical)
		}
		// case-insensitive lookup must work
		if _, ok := Get(strings.ToUpper(canonical)); !ok {
			t.Errorf("provider %q not found case-insensitively", canonical)
		}
		for _, a := range aliases {
			if _, ok := Get(a); !ok {
				t.Errorf("alias %q for %q not registered", a, canonical)
			}
		}
	}
}

// TestRegistryOnlyCloudflare ensures the other 20 providers were removed and
// no accidental registrations remain.
func TestRegistryOnlyCloudflare(t *testing.T) {
	removed := []string{
		"alidns", "aliyun", "tencentcloud", "tencent", "route53", "aws",
		"godaddy", "namecheap", "namesilo", "digitalocean", "do", "linode",
		"hetzner", "gandi", "porkbun", "netlify", "azure", "googleclouddns",
		"gcp", "gcloud", "huaweicloud", "huawei", "bunny", "duckdns", "ovh",
		"vultr", "desec",
	}
	for _, name := range removed {
		if _, ok := Get(name); ok {
			t.Errorf("provider %q should have been removed", name)
		}
	}
	if got := CanonicalNames(); len(got) != 1 || got[0] != "cloudflare" {
		t.Errorf("CanonicalNames: got %v, want [cloudflare]", got)
	}
}

func TestRegistryRejectsUnknown(t *testing.T) {
	if _, ok := Get("definitely-not-a-real-provider"); ok {
		t.Fatal("Get returned ok for unknown provider")
	}
}

// TestProvidersValidateMissingEnv ensures every provider's Build returns a
// helpful error when no credentials are supplied (rather than panicking or
// silently building an unusable client).
func TestProvidersValidateMissingEnv(t *testing.T) {
	for _, name := range CanonicalNames() {
		p, ok := Get(name)
		if !ok {
			t.Fatalf("provider %q missing from registry", name)
		}
		t.Run(name, func(t *testing.T) {
			_, err := p.Build(map[string]string{})
			if err == nil {
				t.Errorf("provider %q built successfully with empty env; expected missing-credential error", name)
			}
		})
	}
}

// TestCloudflareBuild verifies credential resolution order and alias env keys.
func TestCloudflareBuild(t *testing.T) {
	p, ok := Get("cf")
	if !ok {
		t.Fatal("cloudflare alias cf not registered")
	}
	for _, key := range []string{"CLOUDFLARE_DNS_API_TOKEN", "CF_API_TOKEN", "CLOUDFLARE_API_TOKEN"} {
		t.Run(key, func(t *testing.T) {
			provider, err := p.Build(map[string]string{key: "tok-123"})
			if err != nil {
				t.Fatalf("Build with %s: %v", key, err)
			}
			if provider == nil {
				t.Fatal("Build returned nil provider")
			}
		})
	}
}

func TestCanonicalNamesSorted(t *testing.T) {
	names := CanonicalNames()
	if len(names) != 1 || names[0] != "cloudflare" {
		t.Fatalf("CanonicalNames = %v, want [cloudflare]", names)
	}
}
