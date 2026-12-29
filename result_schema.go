package snmp

import (
	_ "embed"
	"encoding/json"
)

//go:embed result-page.schema.json
var resultSchema string

// ResultSchema returns a fresh JSON Schema for v1 CLI and structured tool output.
func ResultSchema() json.RawMessage { return json.RawMessage(resultSchema) }
