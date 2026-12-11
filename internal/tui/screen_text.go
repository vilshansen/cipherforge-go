package tui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/bubbles/textarea"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

var textAreaStyle = lipgloss.NewStyle()

// maxTextLength caps how much text can be entered on the text screens.
//
// It is a variable rather than a constant only so tests can lower it: pushing a
// 100,000-character value through the textarea costs seconds per render, which
// made the limit tests by far the slowest in the suite. Production code never
// reassigns it.
var maxTextLength = 100_000

const (
	// textAreaChrome is the horizontal space kept free around the textarea: the
	// screen margin and the scrollbar column drawn beside it.
	textAreaChrome = 6

	// textAreaMinWidth is the narrowest usable textarea, even on tiny terminals.
	textAreaMinWidth = 20

	// textAreaMaxWidth keeps the input from stretching across very wide
	// terminals where a long single line is harder to read.
	textAreaMaxWidth = 110
)

// confirmStyle highlights the discard-confirmation prompt on the text screen.
var confirmStyle = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("220"))

// TextInputModel lets the user type or paste multi-line text.
type TextInputModel struct {
	prompt         string
	area           textarea.Model
	confirmDiscard bool // true while asking to discard entered text
	atLimit        bool // true when the value has reached maxTextLength
	// pasteRejected is the size of a paste that was refused because it would
	// have exceeded maxTextLength. Zero when the last edit was accepted.
	pasteRejected int
	scrollY       int // tracked viewport offset for the scrollbar
	width         int
	height        int
}

func NewTextInputModel(prompt string) TextInputModel {
	ta := textarea.New()
	ta.Placeholder = "Type or paste here..."
	ta.CharLimit = maxTextLength
	ta.ShowLineNumbers = false
	ta.SetWidth(70)
	ta.SetHeight(10)
	ta.Focus()

	return TextInputModel{
		prompt: prompt,
		area:   ta,
	}
}

// refreshLimit keeps atLimit in sync with the current value length. It uses
// the textarea's own Length() so the flag matches the enforced CharLimit.
func (m *TextInputModel) refreshLimit() {
	m.atLimit = m.area.Length() >= maxTextLength
}

// wrappedRowCount returns how many visual rows `text` occupies when wrapped to
// `width` columns. This is a cheap width-based estimate (rather than a full
// word-wrap render) so that pasting very long input stays responsive; it stays
// within a few rows of the textarea's own wrapping for typical text.
func wrappedRowCount(text string, width int) int {
	if width <= 0 {
		width = 1
	}
	if text == "" {
		return 1
	}
	n := lipgloss.Width(text)
	rows := n / width
	if n%width != 0 {
		rows++
	}
	if rows < 1 {
		rows = 1
	}
	return rows
}

// contentRows returns the number of visual rows the whole value occupies.
func (m TextInputModel) contentRows() int {
	width := m.area.Width()
	total := 0
	for _, ln := range strings.Split(m.area.Value(), "\n") {
		total += wrappedRowCount(ln, width)
	}
	return total
}

// cursorRow returns the visual row of the cursor within the whole content.
func (m TextInputModel) cursorRow() int {
	width := m.area.Width()
	row := 0
	for i, ln := range strings.Split(m.area.Value(), "\n") {
		if i == m.area.Line() {
			// A line no wider than the wrap width can't wrap, so the cursor
			// sits on its first row — skip the expensive LineInfo() call.
			if lipgloss.Width(ln) <= width {
				return row
			}
			return row + m.area.LineInfo().RowOffset
		}
		row += wrappedRowCount(ln, width)
	}
	return row
}

// syncScroll tracks the textarea's viewport offset using the same
// "keep the cursor in view" rule the textarea applies internally.
func (m *TextInputModel) syncScroll() {
	visible := m.area.Height()
	total := m.contentRows()
	if total <= visible {
		m.scrollY = 0
		return
	}
	cr := m.cursorRow()
	if cr < m.scrollY {
		m.scrollY = cr
	} else if cr > m.scrollY+visible-1 {
		m.scrollY = cr - (visible - 1)
	}
	if m.scrollY < 0 {
		m.scrollY = 0
	}
	if maxY := total - visible; m.scrollY > maxY {
		m.scrollY = maxY
	}
}

// withScrollbar overlays the same │/█ scrollbar used on the results screen
// along the right edge of the textarea view when the input overflows.
func (m TextInputModel) withScrollbar(view string, total int) string {
	lines := strings.Split(view, "\n")
	visible := len(lines)
	if visible < 1 {
		return view
	}
	thumb := computeThumb(total, visible, m.scrollY)
	out := make([]string, 0, len(lines))
	for i, ln := range lines {
		glyph := '│'
		if i >= thumb.pos && i < thumb.pos+thumb.size {
			glyph = '█'
		}
		out = append(out, ln+string(glyph))
	}
	return strings.Join(out, "\n")
}

func (m *TextInputModel) SetSize(w, h int) {
	m.width = w
	m.height = h
	// Follow the terminal width. A fixed width either overflowed narrow
	// terminals or left the textarea too small for a 68-column armored line,
	// which is exactly what a pasted message looks like.
	m.area.SetWidth(min(max(w-textAreaChrome, textAreaMinWidth), textAreaMaxWidth))
	m.area.SetHeight(max(3, h-8))
}

func (m TextInputModel) Init() tea.Cmd {
	return textarea.Blink
}

func (m TextInputModel) View() string {
	var b strings.Builder

	b.WriteString(titleStyle.Render(m.prompt))
	b.WriteString("\n\n")

	areaView := m.area.View()
	if total := m.contentRows(); total > m.area.Height() {
		areaView = m.withScrollbar(areaView, total)
	}
	b.WriteString(textAreaStyle.Render(areaView))
	b.WriteString("\n\n")

	if m.confirmDiscard {
		b.WriteString(confirmStyle.Render("Discard entered text?  y: discard  •  esc: keep editing"))
	} else if m.pasteRejected > 0 {
		b.WriteString(confirmStyle.Render(fmt.Sprintf(
			"Pasted text is too large (%d characters, limit %d). Use the file screen for large messages.",
			m.pasteRejected, maxTextLength)))
	} else if m.atLimit {
		b.WriteString(confirmStyle.Render(fmt.Sprintf("Maximum message length reached (%d chars)", maxTextLength)))
	} else {
		b.WriteString(helpStyle.Render("ctrl+s: confirm  •  esc: back"))
	}

	return b.String()
}

func (m Model) updateTextInput(msg tea.Msg) (tea.Model, tea.Cmd) {
	key, ok := msg.(tea.KeyMsg)
	if !ok {
		var cmd tea.Cmd
		m.textInput.area, cmd = m.textInput.area.Update(msg)
		m.textInput.refreshLimit()
		m.textInput.syncScroll()
		return m, cmd
	}

	// While the discard prompt is showing, only y/n/esc have meaning.
	if m.textInput.confirmDiscard {
		switch key.String() {
		case "y", "Y":
			m.textInput.confirmDiscard = false
			m.screen = ScreenMainMenu
			m.mainMenu = NewMainMenuModel(m.version, m.gitCommit)
			return m, nil
		case "n", "N", "esc":
			m.textInput.confirmDiscard = false
			return m, nil
		default:
			return m, nil
		}
	}

	// A paste that would exceed the limit is refused outright rather than
	// truncated. A truncated armored message fails its checksum or base64
	// decode, which presents as "corrupt input" instead of a size limit.
	if key.Paste {
		if m.textInput.area.Length()+len(key.Runes) > maxTextLength {
			m.textInput.pasteRejected = len(key.Runes)
			return m, nil
		}
		m.textInput.pasteRejected = 0
	}

	switch key.String() {
	case "esc":
		if strings.TrimSpace(m.textInput.area.Value()) == "" {
			m.screen = ScreenMainMenu
			m.mainMenu = NewMainMenuModel(m.version, m.gitCommit)
			return m, nil
		}
		m.textInput.confirmDiscard = true
		return m, nil

	case "ctrl+s":
		if m.textInput.pasteRejected > 0 {
			m.showError(fmt.Errorf("pasted text exceeds the %d-character limit; nothing was inserted", maxTextLength))
			return m, nil
		}
		m.inputText = m.textInput.area.Value()
		if strings.TrimSpace(m.inputText) == "" {
			m.showError(fmt.Errorf("input cannot be empty"))
			return m, nil
		}
		m.passwordEntry = NewPasswordModel(m.operation, "text input")
		m.passwordEntry.textMode = true
		if m.operation == "encrypt" {
			return m.confirmPassword()
		}

		m.screen = ScreenPassword
		return m, m.passwordEntry.Init()

	case "pgup", "pgdown":
		// Page up/down: move the cursor to a target one page above/below the
		// current viewport so the textarea's viewport scrolls with it, matching
		// the paging on the results screen.
		page := max(1, m.textInput.area.Height()-1)
		m.textInput.syncScroll()
		if key.String() == "pgup" {
			target := max(0, m.textInput.scrollY-page)
			for m.textInput.cursorRow() > target {
				m.textInput.area, _ = m.textInput.area.Update(tea.KeyMsg{Type: tea.KeyUp})
			}
		} else {
			last := m.textInput.contentRows() - 1
			target := min(last, m.textInput.scrollY+m.textInput.area.Height()-1+page)
			for m.textInput.cursorRow() < target {
				m.textInput.area, _ = m.textInput.area.Update(tea.KeyMsg{Type: tea.KeyDown})
			}
		}
		m.textInput.refreshLimit()
		m.textInput.syncScroll()
		return m, nil
	}

	var cmd tea.Cmd
	m.textInput.area, cmd = m.textInput.area.Update(msg)
	// Any accepted edit supersedes an earlier refused paste, so the warning
	// goes away once the user types or pastes something that fits.
	m.textInput.pasteRejected = 0
	m.textInput.refreshLimit()
	m.textInput.syncScroll()
	return m, cmd
}
