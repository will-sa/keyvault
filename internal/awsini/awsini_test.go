package awsini

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const sample = `# my comment
[default]
region = us-east-1

[profile a-ro]
region = ap-southeast-1
output = json

[profile b-ro]
region = us-east-1`

func load(t *testing.T, text string) *File {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(p, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
	f, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestGetSetUnsetKeepsOtherLines(t *testing.T) {
	f := load(t, sample)
	if got := f.Profiles(); strings.Join(got, ",") != "default,a-ro,b-ro" {
		t.Fatalf("profiles %v", got)
	}
	if v, _ := f.Get("a-ro", "region"); v != "ap-southeast-1" {
		t.Fatalf("region %q", v)
	}
	f.Set("a-ro", ConfigHeader("a-ro"), "credential_process", "/bin/x keychain credential a-ro")
	f.Set("b-ro", ConfigHeader("b-ro"), "region", "eu-west-1")
	f.Set("c-ro", ConfigHeader("c-ro"), "region", "us-west-2")
	want := `# my comment
[default]
region = us-east-1

[profile a-ro]
region = ap-southeast-1
output = json
credential_process = /bin/x keychain credential a-ro

[profile b-ro]
region = eu-west-1

[profile c-ro]
region = us-west-2`
	if got := strings.Join(f.Lines, "\n"); got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
	if !f.Unset("a-ro", "credential_process") || f.Unset("a-ro", "credential_process") {
		t.Fatal("unset should remove once")
	}
	if err := f.Save(); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(f.Path)
	if st.Mode().Perm() != 0600 {
		t.Errorf("mode %v, want 0600", st.Mode().Perm())
	}
}

func TestRemoveSection(t *testing.T) {
	f := load(t, "[a]\nk = 1\n\n[b]\nk = 2\n\n[c]\nk = 3\n")
	if !f.RemoveSection("b") {
		t.Fatal("b not found")
	}
	if got := strings.Join(f.Lines, "\n"); got != "[a]\nk = 1\n\n[c]\nk = 3" {
		t.Fatalf("got:\n%s", got)
	}
	f.RemoveSection("c")
	f.RemoveSection("a")
	if len(f.Lines) != 0 {
		t.Fatalf("left %q", f.Lines)
	}
	if f.RemoveSection("zzz") {
		t.Fatal("missing section reported as removed")
	}
}

func TestMissingFileIsEmpty(t *testing.T) {
	f, err := Load(filepath.Join(t.TempDir(), "nope"))
	if err != nil || len(f.Lines) != 0 {
		t.Fatalf("%v %v", f, err)
	}
	f.Set("x", CredentialsHeader("x"), "aws_access_key_id", "AKIAX")
	if got := strings.Join(f.Lines, "\n"); got != "[x]\naws_access_key_id = AKIAX" {
		t.Fatalf("got %q", got)
	}
}
