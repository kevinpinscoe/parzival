package broker

import (
	"errors"
	"strings"
	"testing"

	"github.com/kevinpinscoe/parzival/internal/consumer"
)

func TestCanonicalizeCloudflareLANGatewayASetAcceptsEachApprovedAction(t *testing.T) {
	for _, action := range []string{"unchanged", "updated", "created"} {
		want := `{"action":"` + action + `"}`
		got, err := canonicalizeCloudflareLANGatewayASet([]byte("  {\"action\": \"" + action + "\"}\n"))
		if err != nil {
			t.Fatalf("%s: unexpected error: %v", action, err)
		}
		if string(got) != want {
			t.Errorf("%s: got %s, want %s", action, got, want)
		}
	}
}

func TestCanonicalizeCloudflareLANGatewayASetRejects(t *testing.T) {
	cases := map[string]string{
		"empty output":      ``,
		"empty object":      `{}`,
		"null":              `null`,
		"wrong top level":   `["updated"]`,
		"bare string":       `"updated"`,
		"not json":          `OK: updated`,
		"wrong value type":  `{"action":true}`,
		"null action":       `{"action":null}`,
		"empty action":      `{"action":""}`,
		"other action":      `{"action":"deleted"}`,
		"case variant":      `{"action":"Updated"}`,
		"padded action":     `{"action":" updated"}`,
		"address in action": `{"action":"192.0.2.10"}`,
		"trailing data":     `{"action":"updated"}garbage`,
		"second object":     `{"action":"updated"}{"action":"created"}`,
		"address field":     `{"action":"updated","address":"192.0.2.10"}`,
		"token field":       `{"action":"updated","token":"x"}`,
		"provider errors":   `{"action":"updated","errors":[]}`,
	}
	for label, raw := range cases {
		if got, err := canonicalizeCloudflareLANGatewayASet([]byte(raw)); err == nil {
			t.Errorf("%s: expected an error, got %s", label, got)
		}
	}
}

// Refusing a smuggled value is only half the property; the error must not
// repeat it either, since errors are logged.
func TestCanonicalizeCloudflareLANGatewayASetNeverEchoesARejectedValue(t *testing.T) {
	const sentinel = "SENTINEL-not-a-real-token"
	for _, raw := range []string{
		`{"action":"` + sentinel + `"}`,
		`{"action":"updated","token":"` + sentinel + `"}`,
		`{"action":"updated"}` + sentinel,
		sentinel,
	} {
		got, err := canonicalizeCloudflareLANGatewayASet([]byte(raw))
		if err == nil {
			t.Fatalf("expected an error for %s", raw)
		}
		if got != nil || strings.Contains(err.Error(), sentinel) {
			t.Errorf("rejected value travelled further: result %s, error %v", got, err)
		}
	}
}

// Startup and every request resolve validators through validatorFor, so this
// is the check that lets the broker start with the operation configured. A
// sibling name must still be refused: the exception is one operation wide.
func TestValidatorForResolvesOnlyTheApprovedCloudflareOperation(t *testing.T) {
	validate, err := validatorFor("cloudflare.lan-gateway-a-set", consumer.Operation{})
	if err != nil {
		t.Fatalf("validatorFor: %v", err)
	}
	if _, err := validate([]byte(`{"action":"unchanged"}`)); err != nil {
		t.Errorf("resolved validator refused an approved response: %v", err)
	}
	if _, err := validatorFor("cloudflare.dns-edit", consumer.Operation{}); !errors.Is(err, errNoResponseValidator) {
		t.Errorf("unapproved cloudflare operation: got %v, want errNoResponseValidator", err)
	}
	withConfig := consumer.Operation{ResponseConfig: map[string]string{"record": "x"}}
	if _, err := validatorFor("cloudflare.lan-gateway-a-set", withConfig); err == nil {
		t.Error("response_config this validator does not read was accepted")
	}
}
