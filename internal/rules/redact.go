package rules

import (
	"regexp"
	"strings"
)

const secretWord = `(?:key|token|secret|password|passwd|credentials?)`

// Each pattern captures (prefix)(secret).
var redactPatterns = []*regexp.Regexp{
	// Flags and assignments: --api-key X, --token=X, API_KEY=X, X-Api-Key: X
	regexp.MustCompile(`(?i)((?:^|[\s"'])-{1,2}(?:[\w-]*[-_])?` + secretWord + `(?:\s+|=)["']?)([^\s"']+)`),
	regexp.MustCompile(`(?i)((?:^|[\s"'])(?:[\w-]*[-_])?` + secretWord + `(?:=|:\s*)["']?)([^\s"']+)`),
	regexp.MustCompile(`(?i)(authorization:\s*(?:[a-z]+\s+)?)([^\s"']+)`),
	// URL query parameters and user:password@host.
	regexp.MustCompile(`(?i)([?&](?:[\w-]*[-_])?(?:api|access|auth)?` + secretWord + `=)([^&#\s"']+)`),
	regexp.MustCompile(`(://[^/\s:@]*:)([^@/\s]+)@`),
}

var sensitiveFlag = regexp.MustCompile(`(?i)^-{1,2}(?:[\w-]*[-_])?` + secretWord + `$`)

// IsReference reports whether a value points at a secret stored elsewhere
// (env var, file, placeholder) instead of containing it.
func IsReference(v string) bool {
	if strings.Contains(v, "${") || strings.Contains(v, "{env:") || strings.Contains(v, "{file:") {
		return true
	}
	return v == "" || strings.ContainsAny(v[:1], "$%</.~")
}

// Redact masks every credential it can recognize in free text such as a shell
// command, a URL or an env value. References like ${TOKEN} are left alone.
func Redact(s string) string {
	for _, sp := range secretPatterns {
		s = maskSecondGroup(sp.pattern, s)
	}
	for _, p := range redactPatterns {
		s = maskSecondGroup(p, s)
	}
	return s
}

// RedactArgs is Redact for an argv, where a flag and its value are separate
// elements.
func RedactArgs(args []string) []string {
	if args == nil {
		return nil
	}
	out := make([]string, len(args))
	for i, a := range args {
		if i > 0 && sensitiveFlag.MatchString(args[i-1]) && !strings.HasPrefix(a, "-") && !IsReference(a) {
			out[i] = MaskSecret(a)
		} else {
			out[i] = Redact(a)
		}
	}
	return out
}

func maskSecondGroup(re *regexp.Regexp, s string) string {
	var sb strings.Builder
	last := 0
	for _, m := range re.FindAllStringSubmatchIndex(s, -1) {
		start, end := m[4], m[5]
		if v := s[start:end]; !IsReference(v) && !strings.Contains(v, maskFill) {
			sb.WriteString(s[last:start])
			sb.WriteString(MaskSecret(v))
			last = end
		}
	}
	sb.WriteString(s[last:])
	return sb.String()
}
