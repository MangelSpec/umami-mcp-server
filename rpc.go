package main

import (
	"bytes"
	"encoding/json"
)

const initializeMethod = "initialize"

type rpcCall struct {
	request Request
	invalid bool
}

type rpcMessage struct {
	batch bool
	calls []rpcCall
}

func parseMessage(data []byte) (rpcMessage, *Error) {
	data = bytes.TrimSpace(data)
	if !json.Valid(data) {
		return rpcMessage{}, &Error{Code: -32700, Message: "Parse error"}
	}

	msg := rpcMessage{batch: data[0] == '['}
	items := []json.RawMessage{data}
	if msg.batch {
		if err := json.Unmarshal(data, &items); err != nil || len(items) == 0 {
			return rpcMessage{}, &Error{Code: -32600, Message: "Invalid Request"}
		}
	}
	for _, item := range items {
		var req Request
		if err := json.Unmarshal(item, &req); err != nil || req.JSONRPC != "2.0" || req.Method == "" {
			msg.calls = append(msg.calls, rpcCall{invalid: true})
			continue
		}
		if req.ID == nil {
			continue
		}
		msg.calls = append(msg.calls, rpcCall{request: req, invalid: msg.batch && req.Method == initializeMethod})
	}
	return msg, nil
}

func (m rpcMessage) dispatch(server *MCPServer) []Response {
	replies := make([]Response, 0, len(m.calls))
	for _, call := range m.calls {
		if call.invalid {
			replies = append(replies, Response{
				JSONRPC: "2.0", ID: call.request.ID, Error: &Error{Code: -32600, Message: "Invalid Request"},
			})
			continue
		}
		replies = append(replies, server.HandleRequest(call.request))
	}
	return replies
}

func (m rpcMessage) payload(replies []Response) any {
	if m.batch {
		return replies
	}
	return replies[0]
}
