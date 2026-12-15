package registry

import (
	"encoding/json"
	"fmt"

	"github.com/senaa07/warden/firewall/internal/canon"
)

// DefinitionHash is sha256(JCS({name, description, inputSchema, outputSchema})) (design 6.5).
// An absent schema hashes as null. A definition that cannot be canonicalized is an error:
// it must never be silently treated as matching (or not matching) a pin.
func DefinitionHash(name, description string, inputSchema, outputSchema json.RawMessage) ([]byte, error) {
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
		return nil, fmt.Errorf("registry: hash definition %q: %w", name, err)
	}
	return canon.SHA256(b), nil
}
