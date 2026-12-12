// Package naming derives an archive's default output path from its input path.
package naming

import "strings"

// OutputPath returns the default output path for an operation and input.
//
// Encryption appends ".cfo"; decryption strips a ".cfo" suffix or appends
// ".dec". The stdin marker "-" passes through unchanged.
func OutputPath(operation, input string) string {
	if input == "-" {
		return "-"
	}
	if operation == "encrypt" {
		return input + ".cfo"
	}
	if strings.HasSuffix(input, ".cfo") {
		return strings.TrimSuffix(input, ".cfo")
	}
	return input + ".dec"
}
