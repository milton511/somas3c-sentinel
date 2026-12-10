// Package planner decides what the supervisor should do next.
//
// The AIPlanner asks an OpenAI-compatible chat endpoint to turn the current
// findings into a list of Intents. The outgoing request is signed through the
// shared adapters.Signer so the model call passes the same policy gate as
// every other tool invocation.
package planner

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"somas3c-sentinel/internal/adapters"
)

// Intent is a single planned action the supervisor should consider next.
type Intent struct {
	ID          string `json:"id,omitempty"`
	Description string `json:"description"`
	Tool        string `json:"tool,omitempty"`
	Target      string `json:"target,omitempty"`
	Technique   string `json:"technique,omitempty"`
	Priority    int    `json:"priority,omitempty"`
}

// AIPlanner decides the next intents by calling an OpenAI-compatible endpoint.
type AIPlanner struct {
	Endpoint string
	Model    string
	Signer   adapters.Signer
	Client   *http.Client
}

const systemPrompt = `You are the planning component of a security assessment engine. You receive the current findings as a JSON array. Decide the next set of actions to take. Respond with ONLY a JSON array of intent objects. Each intent object has:
- "description" (string, required): a short description of the action.
- "tool" (string, optional): the tool to use, e.g. "nmap", "nuclei", "ffuf".
- "target" (string, optional): the target the action applies to.
- "priority" (integer, optional): 1 (highest) to 5 (lowest).
You will be given a list of approved targets in the findings JSON. Every intent you return MUST use one of those exact target values in the target field. Never use a placeholder like "target" or "example.com" unless it appears in the approved list. If no targets are available, return an empty array []. Available tools: nmap, httpx, ffuf, nuclei, http. Do not request any other tool.`

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatRequest struct {
	Model    string        `json:"model"`
	Messages []chatMessage `json:"messages"`
}

type chatResponse struct {
	Choices []struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
	} `json:"choices"`
}

// Plan sends the findings JSON to the model and returns the parsed intents.
// The request is signed with the configured Signer before it is sent.
func (p *AIPlanner) Plan(ctx context.Context, findingsJSON []byte) ([]Intent, error) {
	if p.Signer == nil {
		return nil, fmt.Errorf("planner: signer is required")
	}
	if p.Endpoint == "" {
		return nil, fmt.Errorf("planner: endpoint is required")
	}

	body, err := json.Marshal(chatRequest{
		Model: p.Model,
		Messages: []chatMessage{
			{Role: "system", Content: systemPrompt},
			{Role: "user", Content: string(findingsJSON)},
		},
	})
	if err != nil {
		return nil, fmt.Errorf("planner: marshal request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.Endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("planner: create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	if err := p.Signer.Sign(req, body); err != nil {
		return nil, fmt.Errorf("planner: sign request: %w", err)
	}

	client := p.Client
	if client == nil {
		client = &http.Client{Timeout: 60 * time.Second}
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("planner: request failed: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("planner: read response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("planner: unexpected status %d", resp.StatusCode)
	}

	var parsed chatResponse
	if err := json.Unmarshal(respBody, &parsed); err != nil {
		return nil, fmt.Errorf("planner: parse response: %w", err)
	}
	if len(parsed.Choices) == 0 {
		return nil, fmt.Errorf("planner: response has no choices")
	}

	var intents []Intent
	if err := json.Unmarshal([]byte(parsed.Choices[0].Message.Content), &intents); err != nil {
		return nil, fmt.Errorf("planner: parse intents: %w", err)
	}
	return intents, nil
}
