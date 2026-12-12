package tui

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/vilshansen/cipherforge-go/internal/armor"
	"github.com/vilshansen/cipherforge-go/internal/publish"
	"github.com/vilshansen/cipherforge-go/pkg/cipherforge"
)

// barStyle colours the filled portion of the progress bar — matches password box.
var barStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("226"))

// ProgressModel shows live progress during encryption/decryption.
// It receives progressTickMsg updates from the worker goroutine via a channel
// and renders a progress bar with bytes processed and elapsed time.
type ProgressModel struct {
	operation      string
	inputFile      string
	outputFile     string
	bytesProcessed int64
	totalBytes     int64
	startTime      time.Time
	width          int
	height         int
}

func NewProgressModel(operation, inputFile, outputFile string) ProgressModel {
	fi, _ := os.Stat(inputFile)
	var total int64
	if fi != nil {
		total = fi.Size()
	}
	return ProgressModel{
		operation:  operation,
		inputFile:  inputFile,
		outputFile: outputFile,
		totalBytes: total,
		startTime:  time.Now(),
	}
}

func (m *ProgressModel) SetSize(w, h int) { m.width, m.height = w, h }
func (m ProgressModel) Init() tea.Cmd     { return nil }

func (m ProgressModel) View() string {
	var b strings.Builder

	b.WriteString(titleStyle.Render(fmt.Sprintf("%s — In Progress", operationTitle(m.operation))))
	b.WriteString("\n\n")
	b.WriteString(fmt.Sprintf("    Input:   %s\n", m.inputFile))
	b.WriteString(fmt.Sprintf("    Output:  %s\n", m.outputFile))
	b.WriteString("\n")

	elapsed := time.Since(m.startTime).Round(time.Second)
	mb := float64(m.bytesProcessed) / (1024 * 1024)
	speed := "-"
	if elapsed.Seconds() > 0 {
		speed = fmt.Sprintf("%.1f MB/s", mb/elapsed.Seconds())
	}

	barWidth := 40
	filled := 0
	if m.totalBytes > 0 {
		pct := float64(m.bytesProcessed) / float64(m.totalBytes)
		if pct > 1 {
			pct = 1
		}
		filled = int(pct * float64(barWidth))
	}
	bar := barStyle.Render(strings.Repeat("█", filled)) + strings.Repeat("░", barWidth-filled)

	b.WriteString(fmt.Sprintf("    [%s]  %.0f%%\n", bar, float64(filled)*100/float64(barWidth)))
	b.WriteString(fmt.Sprintf("    %.2f MB  |  %s  |  %s\n", mb, speed, elapsed))
	b.WriteString("\n")
	b.WriteString(subtleStyle.Render("Processing..."))

	return b.String()
}

// updateProgress: all real work is driven by progressTickMsg, handled in Model.Update.
func (m Model) updateProgress(msg tea.Msg) (tea.Model, tea.Cmd) {
	return m, nil
}

// runOperation performs the actual encryption or decryption in a goroutine.
func runOperation(m Model, ch chan<- progressTickMsg) {
	defer close(ch)

	var err error
	if m.textMode {
		var result string
		if m.operation == "encrypt" {
			result, err = runTextEncrypt(m.inputText, m.password, ch)
		} else {
			result, err = runTextDecrypt(m.inputText, m.password, ch)
		}
		if err != nil {
			ch <- progressTickMsg{err: err}
		} else {
			ch <- progressTickMsg{done: true, result: result}
		}
		return
	}
	if m.operation == "encrypt" {
		err = runEncrypt(m.inputFile, m.outputFile, m.password, m.base64, m.forceOverwrite, ch)
	} else {
		err = runDecrypt(m.inputFile, m.outputFile, m.password, m.base64, m.forceOverwrite, ch)
		if err == nil {
			ch <- progressTickMsg{done: true}
			return
		}
	}
	if err != nil {
		ch <- progressTickMsg{err: err}
	}
}

func runEncrypt(inputFile, outputFile string, password []byte, base64, force bool, ch chan<- progressTickMsg) error {
	in, err := os.Open(inputFile)
	if err != nil {
		return fmt.Errorf("open input: %w", err)
	}
	defer in.Close()

	enc := cipherforge.NewEncrypter(password)
	opts := publish.StageOptions{
		Dest:        outputFile,
		Force:       force,
		TempPattern: ".cfo-encrypt-*",
	}
	err = publish.Stage(opts, func(out *os.File) error {
		bufWriter := bufio.NewWriterSize(out, 1024*1024)
		var writer io.Writer = bufWriter
		var armorCloser io.WriteCloser
		if base64 {
			armorCloser = armor.EncodeWriter(bufWriter)
			writer = armorCloser
		}

		encErr := enc.Encrypt(in, writer, func(bytes int64) {
			sendProgress(ch, bytes)
		})
		if armorCloser != nil {
			if closeErr := armorCloser.Close(); closeErr != nil && encErr == nil {
				encErr = closeErr
			}
		}
		if flushErr := bufWriter.Flush(); flushErr != nil && encErr == nil {
			encErr = flushErr
		}
		return encErr
	})
	return publish.DescribeExists(err, "output file %q appeared while processing, so it was left untouched and nothing was written")
}

func runDecrypt(inputFile, outputFile string, password []byte, base64, force bool, ch chan<- progressTickMsg) error {
	in, err := os.Open(inputFile)
	if err != nil {
		return fmt.Errorf("open input: %w", err)
	}

	var reader io.ReadSeeker = in
	if base64 {
		decoded, err := armor.DecodeReader(in)
		in.Close() // done with file; the decoded bytes are in memory
		if err != nil {
			return fmt.Errorf("decode base64: %w", err)
		}
		reader = bytes.NewReader(decoded)
	} else {
		defer in.Close()
	}

	opts := publish.StageOptions{
		Dest:          outputFile,
		Force:         force,
		TempPattern:   ".cfo-decrypt-*",
		WipeOnFailure: true,
		StageStdout:   outputFile == "-",
	}
	err = publish.Stage(opts, func(out *os.File) error {
		return cipherforge.NewDecrypter(password).Decrypt(reader, out, func(bytes int64) {
			sendProgress(ch, bytes)
		})
	})
	return publish.DescribeExists(err, "output file %q appeared while processing, so it was left untouched and nothing was written")
}

// sendProgress sends a progress tick. Blocks briefly if the channel is full
// — the encryption goroutine waits for the UI to catch up.
func sendProgress(ch chan<- progressTickMsg, bytes int64) {
	ch <- progressTickMsg{bytes: bytes}
}

// runTextEncrypt encrypts plaintext in memory and writes armored base64 output to out.
func runTextEncrypt(plaintext string, password []byte, ch chan<- progressTickMsg) (string, error) {
	in := strings.NewReader(plaintext)
	var buf bytes.Buffer

	enc := cipherforge.NewEncrypter(password)
	if err := enc.Encrypt(in, &buf, func(b int64) { sendProgress(ch, b) }); err != nil {
		return "", err
	}

	return armor.EncodeBytes(buf.Bytes())
}

// runTextDecrypt decrypts armored input in memory and returns the plaintext.
func runTextDecrypt(b64input string, password []byte, ch chan<- progressTickMsg) (string, error) {
	if len(b64input) > armor.MaxInputSize {
		return "", fmt.Errorf("armored input exceeds the %d MiB limit", armor.MaxInputSize>>20)
	}
	raw, err := armor.DecodeString(b64input)
	if err != nil {
		return "", fmt.Errorf("invalid base64 input: %w", err)
	}

	in := bytes.NewReader(raw)
	var buf bytes.Buffer

	if err := cipherforge.NewDecrypter(password).Decrypt(in, &buf, func(b int64) { sendProgress(ch, b) }); err != nil {
		return "", err
	}
	return buf.String(), nil
}
