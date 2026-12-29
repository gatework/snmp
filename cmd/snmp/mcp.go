package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strconv"

	"github.com/gatework/snmp"
)

// This offline stdio adapter handles a single client in input order. Every
// message is one JSON-RPC object on a line. Bound framing before decoding.
func serveMCP(ctx context.Context, s *service, in io.Reader, out io.Writer) error {
	stream := bufio.NewScanner(in)
	stream.Buffer(make([]byte, 64<<10), 2*maxPlanBytes)
	enc := json.NewEncoder(out)
	recording, err := loadBatch()
	if err != nil {
		return err
	}
	server := mcpServer{service: s, batch: recording}
	for stream.Scan() {
		if err := ctx.Err(); err != nil {
			return err
		}
		response := server.request(ctx, stream.Bytes())
		if response != nil {
			if err := enc.Encode(response); err != nil {
				return errors.New("cannot write MCP response")
			}
		}
	}
	if stream.Err() != nil {
		return errors.New("cannot read MCP request, maximum line size 2 MiB")
	}
	return ctx.Err()
}

type mcpServer struct {
	service    *service
	batch      frozenBatch
	negotiated bool
	ready      bool
}

type rpcResponse struct {
	Protocol string          `json:"jsonrpc"`
	ID       json.RawMessage `json:"id"`
	Result   any             `json:"result,omitempty"`
	Error    *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func rpcFailure(id json.RawMessage, code int, message string) *rpcResponse {
	return &rpcResponse{Protocol: "2.0", ID: id, Error: &rpcError{Code: code, Message: message}}
}

func (s *mcpServer) request(ctx context.Context, line []byte) *rpcResponse {
	if !json.Valid(line) {
		return rpcFailure(nil, -32700, "Parse error")
	}
	req, ok := fields(line)
	var method, version string
	if !ok || json.Unmarshal(req["jsonrpc"], &version) != nil || version != "2.0" ||
		json.Unmarshal(req["method"], &method) != nil || method == "" {
		return rpcFailure(nil, -32600, "Invalid request")
	}
	id := req["id"]
	if id == nil {
		if method == "notifications/initialized" && s.negotiated {
			s.ready = true
		}
		return nil
	}
	if id[0] != '"' {
		if _, err := strconv.ParseInt(string(id), 10, 64); err != nil {
			return rpcFailure(nil, -32600, "Invalid request ID")
		}
	}
	res := &rpcResponse{Protocol: "2.0", ID: id}
	switch method {
	case "initialize":
		var params struct {
			Version string `json:"protocolVersion"`
		}
		if s.negotiated || json.Unmarshal(req["params"], &params) != nil || params.Version == "" {
			return rpcFailure(id, -32602, "Invalid initialization")
		}
		s.negotiated = true
		res.Result = initialize(params.Version)
	case "ping":
		res.Result = struct{}{}
	case "tools/list", "tools/call":
		if !s.ready {
			return rpcFailure(id, -32002, "Server not initialized")
		}
		if method == "tools/call" {
			return s.call(ctx, id, req["params"])
		}
		res.Result = toolList()
	default:
		return rpcFailure(id, -32601, "Method not found")
	}
	return res
}

func initialize(version string) map[string]any {
	if version != "2025-06-18" {
		version = "2025-11-25"
	}
	return map[string]any{
		"protocolVersion": version,
		"capabilities":    map[string]any{"tools": struct{}{}},
		"serverInfo":      map[string]string{"name": "snmp-offline", "version": "1.0.0"},
		"instructions":    "Offline example. Single-device tools use edge-01. Batch tools only query a frozen, authorized recording. Review and preview do not approve or execute a change.",
	}
}

type toolResult = structuredResult[snmp.ResultPage]

type structuredResult[T any] struct {
	Content    []textContent `json:"content"`
	Structured *T            `json:"structuredContent,omitempty"`
	IsError    bool          `json:"isError,omitempty"`
}

type textContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

func (s *mcpServer) call(ctx context.Context, id, raw json.RawMessage) *rpcResponse {
	params, ok := fields(raw)
	var name string
	if !ok || json.Unmarshal(params["name"], &name) != nil {
		return rpcFailure(id, -32602, "Expected a tool name and arguments")
	}
	for key := range params {
		if key != "name" && key != "arguments" && key != "_meta" {
			return rpcFailure(id, -32602, "Unknown call field")
		}
	}
	op, ok := findOperation(toolOperations(), name)
	if !ok {
		return rpcFailure(id, -32602, "Unknown tool")
	}
	args, err := op.decode(params["arguments"])
	if err != nil {
		return rpcFailure(id, -32602, err.Error())
	}
	if op.batchTool() {
		page, err := s.batch.page(name, args)
		return respond(id, page, err)
	}
	if op.counterTool() {
		page, err := s.service.callV2(ctx, op.name, args)
		return respond(id, page, err)
	}
	page, err := s.service.call(ctx, op.name, args)
	return respond(id, page, err)
}

func respond[T snmp.ResultPage | snmp.ResultPageV2 | batchPage](id json.RawMessage, page T, err error) *rpcResponse {
	result := structuredResult[T]{}
	var text string
	if err != nil {
		result.IsError = true
		text = safeText(err.Error())
	} else {
		data, e := json.Marshal(page)
		if e != nil {
			return rpcFailure(id, -32603, "Cannot encode tool output")
		}
		result.Structured = &page
		text = string(data)
	}
	result.Content = []textContent{{Type: "text", Text: text}}
	return &rpcResponse{Protocol: "2.0", ID: id, Result: result}
}

// Decode exact property names and reject duplicate keys. encoding/json's
// default struct matching also accepts case variants and repeated fields.
func fields(raw []byte) (map[string]json.RawMessage, bool) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	tok, err := decoder.Token()
	if err != nil || tok != json.Delim('{') {
		return nil, false
	}
	out := make(map[string]json.RawMessage)
	for decoder.More() {
		tok, err = decoder.Token()
		key, ok := tok.(string)
		if err != nil || !ok || out[key] != nil {
			return nil, false
		}
		var val json.RawMessage
		if decoder.Decode(&val) != nil {
			return nil, false
		}
		out[key] = val
	}
	_, err = decoder.Token()
	return out, err == nil
}
