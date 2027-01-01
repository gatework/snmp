package snmp

import (
	_ "embed"
	"encoding/json"
)

//go:embed result-page.schema.json
var resultSchema string

// ResultSchema returns a fresh JSON Schema for v1 CLI and structured tool output.
func ResultSchema() json.RawMessage { return json.RawMessage(resultSchema) }

//go:embed result-page-v2.schema.json
var resultSchemaV2 string

// ResultSchemaV2 returns a fresh schema for evidence-bearing result pages.
func ResultSchemaV2() json.RawMessage { return json.RawMessage(resultSchemaV2) }
