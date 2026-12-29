package playbook

import (
	"fmt"
	"regexp"
	"strings"
)

// Step parameter templates are deliberately tiny and deterministic. Only two
// namespaces are accepted, and step references must point at an upstream node:
//
//	{{params.NAME}}              -> runtime parameter supplied for this node
//	{{steps.NODE.task_id}}       -> task id of an upstream node
//	{{steps.NODE.state}}         -> state of an upstream node
//
// Templates are expanded only inside the playbook definition (defaults), never
// inside caller-supplied parameter values, so untrusted task results or user
// strings cannot be re-interpreted as template expressions.

var templateTokenRE = regexp.MustCompile(`\{\{\s*([A-Za-z0-9_.-]+)\s*\}\}`)
var templateIdentRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

type templateRef struct {
	kind  string // "params" | "steps"
	node  string
	field string
	raw   string
}

func parseTemplateToken(token string) (templateRef, error) {
	parts := strings.Split(token, ".")
	switch parts[0] {
	case "params":
		if len(parts) != 2 || !templateIdentRE.MatchString(parts[1]) {
			return templateRef{}, fmt.Errorf("invalid template reference %q", token)
		}
		return templateRef{kind: "params", field: parts[1], raw: token}, nil
	case "steps":
		if len(parts) != 3 || !templateIdentRE.MatchString(parts[1]) {
			return templateRef{}, fmt.Errorf("invalid template reference %q", token)
		}
		if parts[2] != "task_id" && parts[2] != "state" {
			return templateRef{}, fmt.Errorf("unsupported step template field %q (allowed: task_id, state)", token)
		}
		return templateRef{kind: "steps", node: parts[1], field: parts[2], raw: token}, nil
	default:
		return templateRef{}, fmt.Errorf("unsupported template namespace %q", token)
	}
}

// splitTemplateString splits a string into literal and template segments. It
// rejects malformed or stray "{{"/"}}" markers instead of passing them through.
func splitTemplateString(s string) (segments []string, refs []templateRef, err error) {
	if !strings.Contains(s, "{{") && !strings.Contains(s, "}}") {
		return []string{s}, nil, nil
	}
	matches := templateTokenRE.FindAllStringSubmatchIndex(s, -1)
	if len(matches) == 0 {
		return nil, nil, fmt.Errorf("malformed template expression")
	}
	last := 0
	for _, m := range matches {
		literal := s[last:m[0]]
		if strings.Contains(literal, "{{") || strings.Contains(literal, "}}") {
			return nil, nil, fmt.Errorf("malformed template expression")
		}
		if literal != "" {
			segments = append(segments, literal)
		}
		token := s[m[2]:m[3]]
		ref, rerr := parseTemplateToken(token)
		if rerr != nil {
			return nil, nil, rerr
		}
		refs = append(refs, ref)
		segments = append(segments, s[m[0]:m[1]])
		last = m[1]
	}
	tail := s[last:]
	if strings.Contains(tail, "{{") || strings.Contains(tail, "}}") {
		return nil, nil, fmt.Errorf("malformed template expression")
	}
	if tail != "" {
		segments = append(segments, tail)
	}
	return segments, refs, nil
}

func paramsHaveTemplate(params map[string]any) bool {
	for _, v := range params {
		if valueHasTemplate(v) {
			return true
		}
	}
	return false
}

func valueHasTemplate(v any) bool {
	switch t := v.(type) {
	case string:
		return strings.Contains(t, "{{") || strings.Contains(t, "}}")
	case map[string]any:
		for _, child := range t {
			if valueHasTemplate(child) {
				return true
			}
		}
	case []any:
		for _, child := range t {
			if valueHasTemplate(child) {
				return true
			}
		}
	}
	return false
}

func templateAllowed(params map[string]any, walker func(ref templateRef) error) error {
	var walk func(v any) error
	walk = func(v any) error {
		switch t := v.(type) {
		case string:
			_, refs, err := splitTemplateString(t)
			if err != nil {
				return err
			}
			for _, ref := range refs {
				if err := walker(ref); err != nil {
					return err
				}
			}
		case map[string]any:
			for _, child := range t {
				if err := walk(child); err != nil {
					return err
				}
			}
		case []any:
			for _, child := range t {
				if err := walk(child); err != nil {
					return err
				}
			}
		}
		return nil
	}
	for _, v := range params {
		if err := walk(v); err != nil {
			return err
		}
	}
	return nil
}

func reachableUpstream(pb Playbook, from, to string) bool {
	if from == "" || to == "" || from == to {
		return false
	}
	children := map[string][]string{}
	for _, e := range pb.Edges {
		children[e.From] = append(children[e.From], e.To)
	}
	stack := []string{from}
	seen := map[string]bool{from: true}
	for len(stack) > 0 {
		cur := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for _, next := range children[cur] {
			if next == to {
				return true
			}
			if !seen[next] {
				seen[next] = true
				stack = append(stack, next)
			}
		}
	}
	return false
}

func validatePlaybookTemplates(pb Playbook) error {
	nodeSet := map[string]bool{}
	for _, n := range pb.Nodes {
		nodeSet[n.ID] = true
	}
	for _, n := range pb.Nodes {
		err := templateAllowed(n.Params, func(ref templateRef) error {
			switch ref.kind {
			case "params":
				return nil
			case "steps":
				if !nodeSet[ref.node] {
					return fmt.Errorf("unknown node %q", ref.node)
				}
				if ref.node == n.ID {
					return fmt.Errorf("cannot reference own node")
				}
				if !reachableUpstream(pb, ref.node, n.ID) {
					return fmt.Errorf("node %q is not an upstream dependency", ref.node)
				}
				return nil
			}
			return fmt.Errorf("unsupported template reference %q", ref.raw)
		})
		if err != nil {
			return fmt.Errorf("playbook: node %q template: %w", n.ID, err)
		}
	}
	return nil
}

func collectParamTemplateRefs(v any, out map[string]bool) {
	switch t := v.(type) {
	case string:
		_, refs, err := splitTemplateString(t)
		if err != nil {
			return
		}
		for _, ref := range refs {
			if ref.kind == "params" {
				out[ref.field] = true
			}
		}
	case map[string]any:
		for _, child := range t {
			collectParamTemplateRefs(child, out)
		}
	case []any:
		for _, child := range t {
			collectParamTemplateRefs(child, out)
		}
	}
}

func resolveNodeParams(defaults, supplied map[string]any, nodeState map[string]NodeResult) (map[string]any, error) {
	out := make(map[string]any, len(defaults)+len(supplied))
	// Helper params referenced only by {{params.NAME}} templates are consumed
	// during expansion and are not forwarded to the capability unless NAME is
	// also a key in the node's own default params.
	refs := map[string]bool{}
	for k, v := range defaults {
		if _, overridden := supplied[k]; overridden {
			continue
		}
		collectParamTemplateRefs(v, refs)
		rv, err := resolveTemplateValue(v, supplied, nodeState)
		if err != nil {
			return nil, fmt.Errorf("template param %q: %w", k, err)
		}
		out[k] = rv
	}
	for k, v := range supplied {
		// Caller-supplied values are treated as literal data; never expand them.
		if refs[k] {
			if _, isDefault := defaults[k]; !isDefault {
				continue
			}
		}
		out[k] = v
	}
	return out, nil
}

func resolveTemplateValue(v any, supplied map[string]any, nodeState map[string]NodeResult) (any, error) {
	switch t := v.(type) {
	case string:
		return resolveTemplateString(t, supplied, nodeState)
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, child := range t {
			rv, err := resolveTemplateValue(child, supplied, nodeState)
			if err != nil {
				return nil, err
			}
			out[k] = rv
		}
		return out, nil
	case []any:
		out := make([]any, len(t))
		for i, child := range t {
			rv, err := resolveTemplateValue(child, supplied, nodeState)
			if err != nil {
				return nil, err
			}
			out[i] = rv
		}
		return out, nil
	default:
		return v, nil
	}
}

func resolveTemplateString(s string, supplied map[string]any, nodeState map[string]NodeResult) (any, error) {
	if !strings.Contains(s, "{{") && !strings.Contains(s, "}}") {
		return s, nil
	}
	segments, refs, err := splitTemplateString(s)
	if err != nil {
		return nil, err
	}
	lookup := func(ref templateRef) (any, bool, error) {
		switch ref.kind {
		case "params":
			val, ok := supplied[ref.field]
			if !ok {
				return nil, false, fmt.Errorf("missing required runtime parameter %q", ref.field)
			}
			return val, true, nil
		case "steps":
			nr, ok := nodeState[ref.node]
			if !ok {
				return nil, false, fmt.Errorf("upstream node %q has no result yet", ref.node)
			}
			switch ref.field {
			case "task_id":
				if strings.TrimSpace(nr.TaskID) == "" {
					return nil, false, fmt.Errorf("upstream node %q has no task id", ref.node)
				}
				return nr.TaskID, true, nil
			case "state":
				if strings.TrimSpace(nr.State) == "" {
					return nil, false, fmt.Errorf("upstream node %q has no state", ref.node)
				}
				return nr.State, true, nil
			}
		}
		return nil, false, fmt.Errorf("unsupported template reference %q", ref.raw)
	}
	// A single whole-string token preserves non-string values from params.
	if len(refs) == 1 && len(segments) == 1 {
		val, _, lerr := lookup(refs[0])
		if lerr != nil {
			return nil, lerr
		}
		return val, nil
	}
	var b strings.Builder
	for _, seg := range segments {
		if !strings.HasPrefix(seg, "{{") {
			b.WriteString(seg)
			continue
		}
		ref, rerr := parseTemplateToken(strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(seg, "{{"), "}}")))
		if rerr != nil {
			return nil, rerr
		}
		val, _, lerr := lookup(ref)
		if lerr != nil {
			return nil, lerr
		}
		str, ok := val.(string)
		if !ok {
			return nil, fmt.Errorf("template %q must resolve to a string when embedded", ref.raw)
		}
		b.WriteString(str)
	}
	return b.String(), nil
}
