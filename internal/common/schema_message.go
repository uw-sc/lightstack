package common

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"unicode"
)

// jsonschema 4.26.0's validation messages, for the request bodies and query strings Lightstack
// checks against upstream's schemas. A body error's envelope is the validators' one, the same in
// Compute, Block Storage and Identity (FieldSchemaMessage); a query error's is Compute's "Invalid input
// for query parameters …". jsonschema writes a key name as Python's repr
// of it, and so does Lightstack (PythonRepr); a mistyped value it writes as Python's repr too, which
// Lightstack writes as the client sent it, in JSON (OneLineJSON; SPEC-037 FR-010, SPEC-039 FR-014).

// OneLineJSON is the JSON value raw as the client sent it, on one line and separated as Python's
// repr separates a list or a dict (", " and ": "), so a message keeps upstream's layout and its first
// line holds it whole; raw itself when it is not valid JSON.
func OneLineJSON(raw json.RawMessage) string {
	var compact bytes.Buffer
	if json.Compact(&compact, raw) != nil {
		return string(raw)
	}
	return pythonSeparators(compact.Bytes())
}

// pythonSeparators is compact JSON with a space after every ',' and ':' outside its strings.
func pythonSeparators(compact []byte) string {
	var b strings.Builder
	inString, escaped := false, false
	for _, ch := range compact {
		b.WriteByte(ch)
		switch {
		case inString && escaped:
			escaped = false
		case inString && ch == '\\':
			escaped = true
		case ch == '"':
			inString = !inString
		case !inString && (ch == ',' || ch == ':'):
			b.WriteByte(' ')
		}
	}
	return b.String()
}

// FieldSchemaMessage is the validators' message for a body error at field, whose value the client sent
// as raw — Compute's, Block Storage's and Identity's alike (their api/validation/validators.py): "Invalid
// input for field/attribute <field>. Value: <value>. <message>", field the last key of the error's
// path, value the instance there as Python's str() prints it — a string bare, anything else as the
// client sent it, in JSON (OneLineJSON; SPEC-037 FR-010, SPEC-039 FR-014) — and message jsonschema's.
func FieldSchemaMessage(field string, raw json.RawMessage, message string) string {
	value := OneLineJSON(raw)
	var s string
	if trimmed := bytes.TrimSpace(raw); len(trimmed) > 0 && trimmed[0] == '"' && json.Unmarshal(trimmed, &s) == nil {
		value = s
	}
	return "Invalid input for field/attribute " + field + ". Value: " + value + ". " + message
}

// NotOfType is jsonschema's type message for the value raw and the schema's types.
func NotOfType(raw json.RawMessage, types ...string) string {
	return OneLineJSON(raw) + " is not of type '" + strings.Join(types, "', '") + "'"
}

// AdditionalProperties is jsonschema's message for keys a schema does not allow, named sorted.
func AdditionalProperties(keys []string) string {
	verb := "was"
	if len(keys) > 1 {
		verb = "were"
	}
	return "Additional properties are not allowed (" + sortedReprs(keys) + " " + verb + " unexpected)"
}

// PatternMismatch is jsonschema's additionalProperties message for keys that match none of a
// schema's patternProperties, keys and patterns named sorted (jsonschema/_keywords.py:46-53).
func PatternMismatch(keys []string, patterns ...string) string {
	verb := "does"
	if len(keys) > 1 {
		verb = "do"
	}
	return sortedReprs(keys) + " " + verb + " not match any of the regexes: " + sortedReprs(patterns)
}

// sortedReprs is PythonReprs of strs sorted, as jsonschema names keys and patterns.
func sortedReprs(strs []string) string { return PythonReprs(slices.Sorted(slices.Values(strs))) }

// PythonReprs is strs as Python writes them inside a list's repr: each as PythonRepr, joined by ", ".
func PythonReprs(strs []string) string {
	quoted := make([]string, len(strs))
	for i, s := range strs {
		quoted[i] = PythonRepr(s)
	}
	return strings.Join(quoted, ", ")
}

// UnexpectedKeys are the keys of m that allowed does not name, in no particular order.
func UnexpectedKeys[V any](m map[string]V, allowed ...string) []string {
	var extra []string
	for k := range m {
		if !slices.Contains(allowed, k) {
			extra = append(extra, k)
		}
	}
	return extra
}

// PythonRepr writes s as Python's repr writes a str: in pythonQuote's quotes, with pythonEscape's
// escapes.
func PythonRepr(s string) string {
	quote := pythonQuote(s)
	var b strings.Builder
	b.WriteRune(quote)
	for _, r := range s {
		b.WriteString(pythonEscape(r, quote))
	}
	b.WriteRune(quote)
	return b.String()
}

// pythonQuote is the quote Python's repr puts around s: double when s holds a single quote and no
// double quote, else single.
func pythonQuote(s string) rune {
	if strings.ContainsRune(s, '\'') && !strings.ContainsRune(s, '"') {
		return '"'
	}
	return '\''
}

// pythonEscape writes r as Python's repr writes it inside quote: a backslash before the quote and the
// backslash, \t \n \r, and \x, \u or \U escapes for characters that do not print. Space prints; other
// space separators do not.
func pythonEscape(r, quote rune) string {
	switch {
	case r == quote || r == '\\':
		return `\` + string(r)
	case r == '\t':
		return `\t`
	case r == '\n':
		return `\n`
	case r == '\r':
		return `\r`
	case unicode.IsPrint(r):
		return string(r)
	case r <= 0xff:
		return fmt.Sprintf(`\x%02x`, r)
	case r <= 0xffff:
		return fmt.Sprintf(`\u%04x`, r)
	}
	return fmt.Sprintf(`\U%08x`, r)
}
