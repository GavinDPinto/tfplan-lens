package analyze

// Match reports whether name matches the glob pattern.
//
// Only two wildcards are supported: "*" matches any sequence of characters
// (including none) and "?" matches exactly one character. Every other
// character is literal, including '.', '[', ']' and '"', which are common in
// Terraform resource addresses.
func Match(pattern, name string) bool {
	p, n := []rune(pattern), []rune(name)
	pi, ni := 0, 0
	star, mark := -1, 0
	for ni < len(n) {
		switch {
		case pi < len(p) && (p[pi] == '?' || p[pi] == n[ni]) && p[pi] != '*':
			pi++
			ni++
		case pi < len(p) && p[pi] == '*':
			star, mark = pi, ni
			pi++
		case star >= 0:
			// Backtrack: let the last '*' swallow one more character.
			mark++
			ni = mark
			pi = star + 1
		default:
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

// MatchAny reports whether name matches any of the patterns and returns the
// first pattern that matched.
func MatchAny(patterns []string, name string) (string, bool) {
	for _, p := range patterns {
		if Match(p, name) {
			return p, true
		}
	}
	return "", false
}
