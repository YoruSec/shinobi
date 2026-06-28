package shinobi

import (
	"fmt"
	"os"
)

const (
	cReset   = "\033[0m"
	cBold    = "\033[1m"
	cDim     = "\033[2m"
	cRed     = "\033[31m"
	cGreen   = "\033[32m"
	cYellow  = "\033[33m"
	cBlue    = "\033[34m"
	cCyan    = "\033[36m"
	cMagenta = "\033[35m"
)

// Logger writes diagnostics to stderr so stdout stays clean for piping.
type Logger struct {
	silent bool
	color  bool
}

// NewLogger builds a Logger from options, auto-disabling color when stderr is
// not a terminal.
func NewLogger(opts *Options) *Logger {
	return &Logger{silent: opts.Silent, color: !opts.NoColor && isTerminal(os.Stderr)}
}

func isTerminal(f *os.File) bool {
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

func (l *Logger) wrap(color, s string) string {
	if !l.color {
		return s
	}
	return color + s + cReset
}

func (l *Logger) emit(tagColor, tag, format string, a ...interface{}) {
	if l.silent {
		return
	}
	fmt.Fprintf(os.Stderr, "%s %s\n", l.wrap(tagColor, "["+tag+"]"), fmt.Sprintf(format, a...))
}

// Info, Good, Warn, Step are silenced in silent mode.
func (l *Logger) Info(f string, a ...interface{}) { l.emit(cBlue, "*", f, a...) }
func (l *Logger) Good(f string, a ...interface{}) { l.emit(cGreen, "+", f, a...) }
func (l *Logger) Warn(f string, a ...interface{}) { l.emit(cYellow, "-", f, a...) }
func (l *Logger) Step(f string, a ...interface{}) { l.emit(cCyan, ">", f, a...) }

// Err always prints, even in silent mode (fatal conditions must surface).
func (l *Logger) Err(f string, a ...interface{}) {
	fmt.Fprintf(os.Stderr, "%s %s\n", l.wrap(cRed, "[!]"), fmt.Sprintf(f, a...))
}

// Bold returns s wrapped in bold (or unchanged when color is off).
func (l *Logger) Bold(s string) string { return l.wrap(cBold, s) }
