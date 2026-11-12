// Package awsini reads and edits ~/.aws/config and ~/.aws/credentials
// line by line, keeping comments and everything it does not touch.
package awsini

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Paths returns the AWS config and credentials files, honouring
// AWS_CONFIG_FILE and AWS_SHARED_CREDENTIALS_FILE.
func Paths() (configPath, credentialsPath string, err error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", "", err
	}
	configPath = os.Getenv("AWS_CONFIG_FILE")
	if configPath == "" {
		configPath = filepath.Join(home, ".aws", "config")
	}
	credentialsPath = os.Getenv("AWS_SHARED_CREDENTIALS_FILE")
	if credentialsPath == "" {
		credentialsPath = filepath.Join(home, ".aws", "credentials")
	}
	return configPath, credentialsPath, nil
}

// File is an INI file as lines.
type File struct {
	Path  string
	Lines []string
	mode  fs.FileMode
}

// Load reads path; a missing file is an empty File.
func Load(path string) (*File, error) {
	f := &File{Path: path, mode: 0600}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return f, nil
	}
	if err != nil {
		return nil, err
	}
	if st, err := os.Stat(path); err == nil {
		f.mode = st.Mode().Perm()
	}
	text := strings.TrimSuffix(string(data), "\n")
	if text != "" {
		f.Lines = strings.Split(text, "\n")
	}
	return f, nil
}

// Save writes the file atomically, keeping its permissions (0600 for new
// files).
func (f *File) Save() error {
	if err := os.MkdirAll(filepath.Dir(f.Path), 0700); err != nil {
		return err
	}
	tmp := f.Path + ".tmp"
	if err := os.WriteFile(tmp, []byte(strings.Join(f.Lines, "\n")+"\n"), f.mode); err != nil {
		return err
	}
	return os.Rename(tmp, f.Path)
}

// sectionName returns the section of a header line, or "" if the line is
// not a header. In the config file "profile x" becomes "x".
func sectionName(line string) string {
	t := strings.TrimSpace(line)
	if !strings.HasPrefix(t, "[") || !strings.HasSuffix(t, "]") {
		return ""
	}
	name := strings.TrimSpace(t[1 : len(t)-1])
	if rest, ok := strings.CutPrefix(name, "profile "); ok {
		name = strings.TrimSpace(rest)
	}
	return name
}

// span returns the line range [start, end) of a section's body, and the
// header index; header is -1 when the section does not exist.
func (f *File) span(profile string) (header, start, end int) {
	header = -1
	for i, l := range f.Lines {
		name := sectionName(l)
		if name == "" {
			continue
		}
		if header >= 0 {
			return header, header + 1, i
		}
		if name == profile {
			header = i
		}
	}
	if header < 0 {
		return -1, 0, 0
	}
	return header, header + 1, len(f.Lines)
}

// Profiles lists the sections in file order.
func (f *File) Profiles() []string {
	var out []string
	for _, l := range f.Lines {
		if n := sectionName(l); n != "" {
			out = append(out, n)
		}
	}
	return out
}

// Get returns a key's value in a profile.
func (f *File) Get(profile, key string) (string, bool) {
	h, s, e := f.span(profile)
	if h < 0 {
		return "", false
	}
	for _, l := range f.Lines[s:e] {
		k, v, ok := strings.Cut(l, "=")
		if ok && strings.TrimSpace(k) == key {
			return strings.TrimSpace(v), true
		}
	}
	return "", false
}

// Set sets key = value in a profile, adding the section if needed. header
// is the section header to use when adding, e.g. "[profile x]".
func (f *File) Set(profile, header, key, value string) {
	h, s, e := f.span(profile)
	line := key + " = " + value
	if h < 0 {
		if n := len(f.Lines); n > 0 && strings.TrimSpace(f.Lines[n-1]) != "" {
			f.Lines = append(f.Lines, "")
		}
		f.Lines = append(f.Lines, header, line)
		return
	}
	for i := s; i < e; i++ {
		k, _, ok := strings.Cut(f.Lines[i], "=")
		if ok && strings.TrimSpace(k) == key {
			f.Lines[i] = line
			return
		}
	}
	// Insert after the last non-blank line of the section.
	at := e
	for at > s && strings.TrimSpace(f.Lines[at-1]) == "" {
		at--
	}
	f.Lines = append(f.Lines[:at], append([]string{line}, f.Lines[at:]...)...)
}

// Unset removes a key from a profile. It reports whether it was there.
func (f *File) Unset(profile, key string) bool {
	h, s, e := f.span(profile)
	if h < 0 {
		return false
	}
	for i := s; i < e; i++ {
		k, _, ok := strings.Cut(f.Lines[i], "=")
		if ok && strings.TrimSpace(k) == key {
			f.Lines = append(f.Lines[:i], f.Lines[i+1:]...)
			return true
		}
	}
	return false
}

// RemoveSection deletes a profile's header and body, and the blank lines
// that follow it. It reports whether the section existed.
func (f *File) RemoveSection(profile string) bool {
	h, _, e := f.span(profile)
	if h < 0 {
		return false
	}
	f.Lines = append(f.Lines[:h], f.Lines[e:]...)
	for h < len(f.Lines) && h > 0 && strings.TrimSpace(f.Lines[h-1]) == "" && strings.TrimSpace(f.Lines[h]) == "" {
		f.Lines = append(f.Lines[:h], f.Lines[h+1:]...)
	}
	return true
}

// ConfigHeader is the header of a profile in the config file.
func ConfigHeader(profile string) string {
	if profile == "default" {
		return "[default]"
	}
	return fmt.Sprintf("[profile %s]", profile)
}

// CredentialsHeader is the header of a profile in the credentials file.
func CredentialsHeader(profile string) string {
	return "[" + profile + "]"
}
