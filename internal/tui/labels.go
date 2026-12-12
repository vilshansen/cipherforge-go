package tui

// operationTitle returns the human-readable name of an operation.
func operationTitle(operation string) string {
	switch operation {
	case "encrypt":
		return "Encrypt"
	case "decrypt":
		return "Decrypt"
	default:
		return operation
	}
}
