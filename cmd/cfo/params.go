package main

import (
	"fmt"
	"os"
	"syscall"

	"golang.org/x/term"
)

// params holds parsed command-line configuration.
type params struct {
	Operation   string   // "encrypt" or "decrypt"
	Inputs      []string // expanded input file paths
	Output      string   // -o override, or ""
	SecretFile  string   // -s/--secret-file: read the secret from a file (decrypt only)
	Quiet       bool
	Force       bool
	Base64      bool // wrap I/O in base64 transport encoding
	Interactive bool // launch TUI instead of CLI mode
}

// isInputArg reports whether arg is a positional input: either the stdin
// marker "-" or a filename that does not look like a flag.
//
// The length check is not cosmetic. The previous form indexed arg[0]
// unconditionally, so an empty argument (an unset shell variable, for example)
// panicked with "index out of range" instead of producing a usage error.
func isInputArg(arg string) bool {
	return arg == "-" || (len(arg) > 0 && arg[0] != '-')
}

// collectInputs reads positional inputs starting at args[start] and returns
// them with the index of the first argument it did not consume.
func collectInputs(args []string, start int) ([]string, int) {
	var inputs []string
	i := start
	for i < len(args) && isInputArg(args[i]) {
		inputs = append(inputs, args[i])
		i++
	}
	return inputs, i
}

// nextValue consumes the value that must follow a flag.
func nextValue(args []string, i *int, flag, what string) (string, error) {
	*i = *i + 1
	if *i >= len(args) || !isInputArg(args[*i]) {
		return "", fmt.Errorf("%s requires %s", flag, what)
	}
	return args[*i], nil
}

// getParameters parses command-line arguments.
func getParameters() (params, error) {
	var p params
	args := os.Args[1:]
	var encryptInputs, decryptInputs []string
	var outputSeen bool

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "" {
			return params{}, fmt.Errorf("empty argument is not a valid filename")
		}

		switch arg {
		case "-q", "--quiet":
			p.Quiet = true
			continue
		case "-f", "--force":
			p.Force = true
			continue
		case "-b", "--base64":
			p.Base64 = true
			continue
		case "-i", "--interactive":
			p.Interactive = true
			continue
		}

		switch arg {
		case "-h", "--help":
			showHelp()
			os.Exit(0)
		case "-v", "--version":
			fmt.Printf("cfo %s\n", Version)
			os.Exit(0)
		case "-e", "-d":
			inputs, next := collectInputs(args, i+1)
			if arg == "-e" {
				encryptInputs = append(encryptInputs, inputs...)
			} else {
				decryptInputs = append(decryptInputs, inputs...)
			}
			i = next - 1
		case "-o":
			if outputSeen {
				return params{}, fmt.Errorf("-o may only be specified once")
			}
			outputSeen = true
			value, err := nextValue(args, &i, "-o", "an output filename")
			if err != nil {
				return params{}, err
			}
			p.Output = value
		case "-s", "--secret-file":
			if p.SecretFile != "" {
				return params{}, fmt.Errorf("-s/--secret-file may only be specified once")
			}
			value, err := nextValue(args, &i, "-s/--secret-file", "a filename")
			if err != nil {
				return params{}, err
			}
			p.SecretFile = value
		default:
			return params{}, fmt.Errorf("unknown argument: %s", arg)
		}
	}

	// Determine operation and inputs.
	switch {
	case len(encryptInputs) > 0 && len(decryptInputs) > 0:
		return params{}, fmt.Errorf("provide exactly one flag: -e or -d")
	case len(decryptInputs) > 0:
		p.Operation = "decrypt"
		p.Inputs = decryptInputs
	case len(encryptInputs) > 0:
		p.Operation = "encrypt"
		p.Inputs = encryptInputs
	case !term.IsTerminal(int(syscall.Stdin)):
		p.Operation = "encrypt"
		p.Inputs = []string{"-"}
	default:
		// No flags and an interactive terminal: launch the TUI.
		p.Interactive = true
	}

	// Decrypt from stdin is not supported.
	if p.Operation == "decrypt" && len(p.Inputs) > 0 && p.Inputs[0] == "-" {
		return params{}, fmt.Errorf("decrypt from stdin is not supported (seek required for trailer HMAC)")
	}

	// A secret file is a decryption input. Encryption always generates its own
	// secret, and the TUI owns its secret prompt.
	if p.SecretFile != "" {
		if p.Operation != "decrypt" {
			return params{}, fmt.Errorf("-s/--secret-file is only valid with -d (decryption)")
		}
		if p.Interactive {
			return params{}, fmt.Errorf("-s/--secret-file cannot be combined with -i (the TUI reads the secret itself)")
		}
	}

	return p, nil
}
