// Package awsini reads and edits ~/.aws/config and ~/.aws/credentials
// line by line, keeping comments and everything it does not touch.
package awsini

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/will-sa/keyvault/internal/filelock"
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
	Path     string
	Lines    []string
	mode     fs.FileMode
	original []byte
	existed  bool
}

// Load reads path; a missing file is an empty File.
func Load(path string) (*File, error) {
	path, err := resolvePath(path)
	if err != nil {
		return nil, err
	}
	f := &File{Path: path, mode: 0600}
	r, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return f, nil
	}
	if err != nil {
		return nil, err
	}
	defer r.Close()
	st, err := r.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	f.mode = st.Mode().Perm()
	f.original = data
	f.existed = true
	f.Lines = parseLines(data)
	return f, nil
}

func parseLines(data []byte) []string {
	if text := strings.TrimSuffix(string(data), "\n"); text != "" {
		return strings.Split(text, "\n")
	}
	return nil
}

func (f *File) contents() []byte { return []byte(strings.Join(f.Lines, "\n") + "\n") }

// Save replaces the file atomically, keeping its permissions. If the file
// has changed since Load, the caller must reapply its edit to a fresh snapshot.
func (f *File) Save() error {
	return f.write(f.contents())
}

func (f *File) reload() (*File, error) {
	latest, err := Load(f.Path)
	if err == nil && latest.Path != f.Path {
		return nil, fmt.Errorf("%s now points to a different file", f.Path)
	}
	return latest, err
}

func (f *File) unchanged() error {
	latest, err := f.reload()
	if err != nil {
		return err
	}
	if latest.existed != f.existed || latest.mode != f.mode || !bytes.Equal(latest.original, f.original) {
		return fmt.Errorf("%s changed since it was read", f.Path)
	}
	return nil
}

// RefreshProfile reloads the file and preserves external edits to other profiles.
func (f *File) RefreshProfile(profile string) (*File, error) {
	original := &File{Lines: parseLines(f.original)}
	return f.reloadProfile(profile, original.profileLines(profile))
}

// CheckProfile checks that a saved profile still matches the staged edit.
func (f *File) CheckProfile(profile string) error {
	_, err := f.reloadProfile(profile, f.profileLines(profile))
	return err
}

func (f *File) reloadProfile(profile string, expected []string) (*File, error) {
	latest, err := f.reload()
	if err != nil {
		return nil, err
	}
	seen := false
	for _, name := range latest.Profiles() {
		if name == profile {
			if seen {
				return nil, fmt.Errorf("profile %q appears more than once in %s", profile, f.Path)
			}
			seen = true
		}
	}
	if !slices.Equal(latest.profileLines(profile), expected) {
		return nil, fmt.Errorf("profile %q in %s changed since it was read", profile, f.Path)
	}
	return latest, nil
}

// RestoreProfile reverts a staged edit while preserving external edits to
// other profiles. A concurrent change to the same profile is a conflict.
func (f *File) RestoreProfile(profile string) error {
	latest, err := f.reloadProfile(profile, f.profileLines(profile))
	if err != nil {
		return err
	}
	if bytes.Equal(latest.original, f.contents()) {
		if f.existed {
			return latest.write(f.original)
		}
		if err := latest.unchanged(); err != nil {
			return err
		}
		return os.Remove(latest.Path)
	}
	original := &File{Lines: parseLines(f.original)}
	if old := original.profileLines(profile); len(old) != 0 {
		header, _, _ := latest.span(profile)
		latest.Lines = slices.Replace(latest.Lines, header, header+len(latest.profileLines(profile)), old...)
	} else {
		latest.RemoveSection(profile)
	}
	return latest.Save()
}

func (f *File) write(data []byte) error {
	if err := os.MkdirAll(filepath.Dir(f.Path), 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(f.Path), ".keyvault-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Chmod(f.mode); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := f.unchanged(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), f.Path)
}

// resolvePath pins an existing symlink to its target. Missing files and
// directories are allowed, while dangling links are reported to the caller.
func resolvePath(path string) (string, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	resolved, err := filepath.EvalSymlinks(path)
	if !errors.Is(err, fs.ErrNotExist) {
		return resolved, err
	}
	if _, statErr := os.Lstat(path); !errors.Is(statErr, fs.ErrNotExist) {
		return "", err
	}
	parent, err := resolvePath(filepath.Dir(path))
	if err != nil {
		return "", err
	}
	return filepath.Join(parent, filepath.Base(path)), nil
}

// WithLock holds exclusive locks for both AWS files while fn reads and
// updates them. The sidecars remain in place across file replacements.
func WithLock(ctx context.Context, configPath, credentialsPath string, fn func(configPath, credentialsPath string) error) error {
	configPath, err := resolvePath(configPath)
	if err != nil {
		return err
	}
	credentialsPath, err = resolvePath(credentialsPath)
	if err != nil {
		return err
	}
	if configPath == credentialsPath {
		return errors.New("AWS config and credentials must be separate files")
	}
	paths := []string{configPath + ".keyvault.lock", credentialsPath + ".keyvault.lock"}
	return filelock.With(ctx, paths, func() error { return fn(configPath, credentialsPath) })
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

func (f *File) profileLines(profile string) []string {
	header, _, end := f.span(profile)
	if header < 0 {
		return nil
	}
	for end > header+1 && strings.TrimSpace(f.Lines[end-1]) == "" {
		end--
	}
	return f.Lines[header:end]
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
