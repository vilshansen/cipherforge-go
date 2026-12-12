package naming

import "testing"

func TestOutputPath(t *testing.T) {
	tests := []struct {
		op    string
		input string
		want  string
	}{
		{"encrypt", "doc.pdf", "doc.pdf.cfo"},
		{"encrypt", "file", "file.cfo"},
		{"decrypt", "doc.pdf.cfo", "doc.pdf"},
		{"decrypt", "doc.pdf", "doc.pdf.dec"},
		{"decrypt", "archive.tar.gz.cfo", "archive.tar.gz"},
		{"encrypt", "-", "-"},
		{"decrypt", "-", "-"},
	}
	for _, tt := range tests {
		if got := OutputPath(tt.op, tt.input); got != tt.want {
			t.Errorf("OutputPath(%q, %q) = %q, want %q", tt.op, tt.input, got, tt.want)
		}
	}
}
