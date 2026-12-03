package dnsproviders

import (
	"sort"
	"testing"
)

// TestRegistryCloudflareOnly verifies the shipped registry end to end: init
// registers Cloudflare under its canonical name and alias, lookups are
// case-insensitive, removed/unknown names are rejected, and CanonicalNames
// exposes exactly the one canonical provider in sorted order. The registry
// framework stays generic so additional providers can be re-added later.
func TestRegistryCloudflareOnly(t *testing.T) {
	for _, name := range []string{"cloudflare", "cf", "CLOUDFLARE", "Cf"} {
		if p, ok := Get(name); !ok || p == nil {
			t.Errorf("Get(%q) = %v, %v; want registered provider", name, p, ok)
		}
	}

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
	if _, ok := Get("definitely-not-a-real-provider"); ok {
		t.Fatal("Get returned ok for unknown provider")
	}

	names := CanonicalNames()
	if len(names) != 1 || names[0] != "cloudflare" {
		t.Errorf("CanonicalNames() = %v, want [cloudflare]", names)
	}
	if !sort.StringsAreSorted(names) {
		t.Errorf("CanonicalNames() = %v, want sorted", names)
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
