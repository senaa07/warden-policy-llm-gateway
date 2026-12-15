package registry

import (
	"encoding/json"

	"github.com/senaa07/warden/firewall/internal/canon"
)

// DefinitionHash is sha256(JCS({name, description, inputSchema, outputSchema})) (design 6.5).
// An absent output schema hashes as null.
func DefinitionHash(name, description string, inputSchema, outputSchema json.RawMessage) []byte {
	if len(outputSchema) == 0 {
		outputSchema = json.RawMessage("null")
	}
	if len(inputSchema) == 0 {
		inputSchema = json.RawMessage("null")
	}
	b, err := canon.JCS(map[string]any{
		"name": name, "description": description,
		"inputSchema": inputSchema, "outputSchema": outputSchema,
	})
	if err != nil {
		// Unreachable for valid RawMessage input; an unhashable definition must never match a pin.
		return nil
	}
	return canon.SHA256(b)
}
