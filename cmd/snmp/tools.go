package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"

	"github.com/gatework/snmp"
)

type tool struct {
	Output      json.RawMessage `json:"outputSchema"`
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Input       map[string]any  `json:"inputSchema"`
	Annotations map[string]bool `json:"annotations"`
}

func toolList() map[string][]tool {
	var tools []tool
	for _, op := range toolOperations() {
		output := snmp.ResultSchema()
		if op.batchTool() {
			output = batchSchema
		} else if op.counterTool() {
			output = snmp.ResultSchemaV2()
		}
		tools = append(tools, tool{
			Name: op.name, Output: output, Description: op.description, Input: op.schema(),
			Annotations: map[string]bool{"readOnlyHint": true, "destructiveHint": false, "openWorldHint": false},
		})
	}
	return map[string][]tool{"tools": tools}
}

func (op operation) schema() map[string]any {
	props := make(map[string]any)
	for _, field := range op.fields {
		prop := map[string]any{"type": "string", "minLength": 1}
		switch field {
		case "name", "symbol":
			prop["enum"] = publishedMethods(field == "symbol")
			if op.batchTool() {
				prop["enum"] = batchNames()
			}
		case "index", "prefix":
			prop["pattern"] = `^(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*))*$`
		case "device":
			if op.batchTool() {
				prop["enum"] = batchDevices()
			} else {
				prop["default"] = defaultDevice
				prop["enum"] = []string{defaultDevice}
			}
		case "limit":
			prop = map[string]any{"type": "integer", "minimum": 1, "maximum": 100, "default": 25}
		case "if_index":
			prop = map[string]any{"type": "integer", "minimum": 1, "maximum": 2147483647}
			if op.counterTool() {
				prop["enum"] = []int{1, 2}
			}
		case "plan":
			prop = map[string]any{"type": []string{"string", "object"}, "description": "Canonical plan JSON, at most 1 MiB. Pass the exact JSON text if your client sorts object keys."}
		}
		props[field] = prop
	}
	input := map[string]any{"type": "object", "properties": props, "additionalProperties": false}
	if len(op.required) > 0 {
		input["required"] = op.required
	}
	if len(op.exclusive) > 0 {
		var one []map[string][]string
		for _, k := range op.exclusive {
			one = append(one, map[string][]string{"required": {k}})
		}
		input["oneOf"] = one
	}
	if op.name == "method.read" {
		input["not"] = map[string][]string{"required": {"index", "prefix"}}
	}
	if op.name == "port.issues" {
		input["not"] = map[string][]string{"required": {"port", "if_index"}}
	}
	return input
}

func (op operation) decode(raw json.RawMessage) (arguments, error) {
	if raw == nil {
		raw = json.RawMessage("{}")
	}
	props, ok := fields(raw)
	if !ok {
		return arguments{}, errors.New("expected a JSON object")
	}
	seen := make(map[string]bool, len(props))
	for key, value := range props {
		if !slices.Contains(op.fields, key) || bytes.Equal(value, []byte("null")) {
			return arguments{}, errors.New("unexpected or null tool argument")
		}
		seen[key] = true
	}
	a := arguments{Limit: 25, tool: true}
	names := publishedMethods(false)
	if op.batchTool() {
		names = batchNames()
	} else {
		a.Device = defaultDevice
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return arguments{}, errors.New("invalid tool argument type")
	}
	if seen["name"] && !slices.Contains(names, a.Name) || seen["symbol"] && !slices.Contains(publishedMethods(true), a.Symbol) {
		return arguments{}, errors.New("method unavailable")
	}
	if seen["plan"] && a.Plan[0] == '"' {
		var text string
		if json.Unmarshal(a.Plan, &text) != nil {
			return arguments{}, errors.New("invalid plan JSON string")
		}
		a.Plan = json.RawMessage(text)
	}
	if seen["plan"] && !validPlan(a.Plan) {
		return arguments{}, errors.New("expected a plan object of at most 1 MiB")
	}
	return a, op.validate(a, seen)
}
