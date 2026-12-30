package broker

import (
	"encoding/json"
	"fmt"
)

// cloudflareLANGatewayASetResult is the declared response shape of the
// cloudflare.lan-gateway-a-set helper: what it did to the one DNS record it
// manages, and nothing else. The address, the record and any text from the
// DNS provider are deliberately absent.
type cloudflareLANGatewayASetResult struct {
	Action string `json:"action"`
}

// cloudflareLANGatewayASetActions is the closed set of values the helper may
// report. An unconstrained string would be a channel a faulty helper could
// use to hand its credential back to the client.
var cloudflareLANGatewayASetActions = map[string]bool{
	"unchanged": true,
	"updated":   true,
	"created":   true,
}

func init() {
	responseValidators["cloudflare.lan-gateway-a-set"] = canonicalizeCloudflareLANGatewayASet
}

// canonicalizeCloudflareLANGatewayASet decodes raw against the approved shape
// (decodeExactlyOne refuses unknown fields and trailing data), checks the
// action against its closed set, then re-marshals the typed value fresh.
func canonicalizeCloudflareLANGatewayASet(raw []byte) (json.RawMessage, error) {
	var result cloudflareLANGatewayASetResult
	if err := decodeExactlyOne(raw, &result); err != nil {
		return nil, fmt.Errorf("cloudflare.lan-gateway-a-set: response did not match the approved shape: %w", err)
	}
	// The offending value is deliberately not in the error: errors are logged.
	if !cloudflareLANGatewayASetActions[result.Action] {
		return nil, fmt.Errorf("cloudflare.lan-gateway-a-set: response action is not an approved value")
	}
	canonical, err := json.Marshal(result)
	if err != nil {
		return nil, fmt.Errorf("cloudflare.lan-gateway-a-set: marshal canonical response: %w", err)
	}
	return canonical, nil
}
