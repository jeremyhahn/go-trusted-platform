package uboot

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeWget stands in for wget on PATH: it serves $FAKE_PRIMARY for the
// release mirror and $FAKE_FALLBACK for the GitHub tag archive, logging every
// URL it is asked for. An empty variable is a network failure (wget exit 4);
// any other URL is a server error (exit 8). No network is touched.
const fakeWget = `#!/bin/sh
out=""
url=""
while [ $# -gt 0 ]; do
	case "$1" in
	-O) out="$2"; shift 2 ;;
	-*) shift ;;
	*) url="$1"; shift ;;
	esac
done
echo "$url" >> "$FAKE_WGET_LOG"
case "$url" in
https://ftp.denx.de/*) src="$FAKE_PRIMARY" ;;
https://github.com/u-boot/u-boot/archive/*) src="$FAKE_FALLBACK" ;;
*) exit 8 ;;
esac
[ -n "$src" ] || exit 4
cp "$src" "$out"
`

func fileSum(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// gzipSourceArchive writes a .tar.gz holding u-boot-<version>/README, the
// shape of the GitHub tag archive.
func gzipSourceArchive(t *testing.T, path, top, readme string) {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: top + "/", Typeflag: tar.TypeDir, Mode: 0o755}); err != nil {
		t.Fatal(err)
	}
	if err := tw.WriteHeader(&tar.Header{Name: top + "/README", Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(readme))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte(readme)); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestBuildScriptSourceFallback runs the real build-uboot.sh up to the
// unpacked source tree, with a fake wget, to prove the release tarball is
// preferred, the GitHub tag archive is the fallback, a cached fallback is
// reused, and every archive is verified fail-closed against its own pin.
func TestBuildScriptSourceFallback(t *testing.T) {
	for _, tool := range []string{"bash", "tar", "gzip", "sha256sum"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Fatalf("%s is required for this test", tool)
		}
	}
	_, bzipErr := exec.LookPath("bzip2")
	script := filepath.Join(repoBuilderDir(t), "build-uboot.sh")
	top := "u-boot-" + DefaultVersion
	releaseName := top + ".tar.bz2"
	fallbackName := top + "-github.tar.gz"
	releaseURL := "https://ftp.denx.de/pub/u-boot/" + releaseName
	githubURL := "https://github.com/u-boot/u-boot/archive/refs/tags/v" + DefaultVersion + ".tar.gz"

	fixtures := t.TempDir()
	fallbackArchive := filepath.Join(fixtures, "fallback.tar.gz")
	gzipSourceArchive(t, fallbackArchive, top, "fallback\n")
	fallbackSum := fileSum(t, fallbackArchive)
	releaseArchive := ""
	releaseSum := strings.Repeat("1", 64)
	if bzipErr == nil {
		tree := filepath.Join(fixtures, "tree")
		if err := os.MkdirAll(filepath.Join(tree, top), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(tree, top, "README"), []byte("release\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		releaseArchive = filepath.Join(fixtures, "release.tar.bz2")
		if out, err := exec.Command("tar", "-cjf", releaseArchive, "-C", tree, top).CombinedOutput(); err != nil {
			t.Fatalf("tar -cjf: %v\n%s", err, out)
		}
		releaseSum = fileSum(t, releaseArchive)
	}

	bin := filepath.Join(fixtures, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "wget"), []byte(fakeWget), 0o755); err != nil {
		t.Fatal(err)
	}

	type result struct {
		err    error
		output string
		urls   []string
		work   string
		out    string
	}
	run := func(t *testing.T, primary, fallback, releasePin, fallbackPin string, cachedFallback bool) result {
		t.Helper()
		root := t.TempDir()
		dirs := map[string]string{}
		for _, d := range []string{"keys", "configs", "src", "work", "out", "home"} {
			dirs[d] = filepath.Join(root, d)
			if err := os.MkdirAll(dirs[d], 0o755); err != nil {
				t.Fatal(err)
			}
		}
		for _, f := range []string{"PK.crt", "KEK.crt", "DB.crt"} {
			if err := writeFile(dirs["keys"], f, "placeholder "+f); err != nil {
				t.Fatal(err)
			}
		}
		for _, f := range []string{"common-efi.config", "rpi_arm64-tpm.config", "qemu_arm64-tpm.config", "tpm-soft-spi.dts"} {
			if err := writeFile(dirs["configs"], f, "# placeholder\n"); err != nil {
				t.Fatal(err)
			}
		}
		if cachedFallback {
			data, err := os.ReadFile(fallbackArchive)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dirs["src"], fallbackName), data, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		log := filepath.Join(root, "wget.log")
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "bash", script)
		cmd.Env = []string{
			"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH"),
			"HOME=" + dirs["home"],
			"UBOOT_VERSION=" + DefaultVersion,
			"UBOOT_SHA256=" + releasePin,
			"UBOOT_FALLBACK_SHA256=" + fallbackPin,
			"UBOOT_CACHE_KEY=test",
			"UBOOT_OWNER_GUID=" + DefaultOwnerGUID,
			"UBOOT_OUT_DIR=" + dirs["out"],
			"UBOOT_KEYS_DIR=" + dirs["keys"],
			"UBOOT_CONFIGS_DIR=" + dirs["configs"],
			"UBOOT_SRC_DIR=" + dirs["src"],
			"UBOOT_WORK_DIR=" + dirs["work"],
			"UBOOT_STOP_AFTER_SOURCE=1",
			"FAKE_WGET_LOG=" + log,
			"FAKE_PRIMARY=" + primary,
			"FAKE_FALLBACK=" + fallback,
		}
		output, err := cmd.CombinedOutput()
		var urls []string
		if data, rerr := os.ReadFile(log); rerr == nil {
			urls = strings.Fields(string(data))
		}
		return result{err: err, output: string(output), urls: urls, work: dirs["work"], out: dirs["out"]}
	}
	wantURLs := func(t *testing.T, r result, want ...string) {
		t.Helper()
		if strings.Join(r.urls, " ") != strings.Join(want, " ") {
			t.Errorf("wget fetched %q, want %q\noutput:\n%s", r.urls, want, r.output)
		}
	}
	wantReadme := func(t *testing.T, r result, want string) {
		t.Helper()
		if r.err != nil {
			t.Fatalf("build-uboot.sh: %v\n%s", r.err, r.output)
		}
		data, err := os.ReadFile(filepath.Join(r.work, top, "README"))
		if err != nil {
			t.Fatalf("source not extracted: %v\noutput:\n%s", err, r.output)
		}
		if string(data) != want {
			t.Errorf("extracted README = %q, want %q", data, want)
		}
		if !strings.Contains(r.output, "source ready: ") {
			t.Errorf("output lacks the source-ready line:\n%s", r.output)
		}
	}
	wantFailed := func(t *testing.T, r result) {
		t.Helper()
		if r.err == nil {
			t.Fatalf("build-uboot.sh succeeded, want a failure:\n%s", r.output)
		}
		if strings.Contains(r.output, "verified") || strings.Contains(r.output, "source ready") {
			t.Errorf("failed source step still reported success:\n%s", r.output)
		}
		if _, err := os.Stat(filepath.Join(r.work, top)); !os.IsNotExist(err) {
			t.Errorf("source tree extracted after a failed source step (stat err %v)", err)
		}
		if _, err := os.Stat(filepath.Join(r.out, "manifest.json")); !os.IsNotExist(err) {
			t.Errorf("manifest written after a failed source step (stat err %v)", err)
		}
	}

	t.Run("release ok", func(t *testing.T) {
		if bzipErr != nil {
			t.Skip("bzip2 is not installed: the release tarball fixture is a .tar.bz2")
		}
		r := run(t, releaseArchive, fallbackArchive, releaseSum, fallbackSum, false)
		wantReadme(t, r, "release\n")
		wantURLs(t, r, releaseURL)
		if !strings.Contains(r.output, "verified "+releaseName) {
			t.Errorf("output lacks %q:\n%s", "verified "+releaseName, r.output)
		}
	})
	t.Run("release fails, fallback ok", func(t *testing.T) {
		r := run(t, "", fallbackArchive, releaseSum, fallbackSum, false)
		wantReadme(t, r, "fallback\n")
		wantURLs(t, r, releaseURL, githubURL)
		for _, want := range []string{"falling back", "verified " + fallbackName} {
			if !strings.Contains(r.output, want) {
				t.Errorf("output lacks %q:\n%s", want, r.output)
			}
		}
	})
	t.Run("cached fallback reused", func(t *testing.T) {
		r := run(t, "", "", releaseSum, fallbackSum, true)
		wantReadme(t, r, "fallback\n")
		// A cached fallback archive is used as is: the release mirror is
		// not waited on again (it has timed out on CI).
		wantURLs(t, r)
	})
	t.Run("fallback checksum mismatch", func(t *testing.T) {
		r := run(t, "", fallbackArchive, releaseSum, strings.Repeat("0", 64), false)
		wantFailed(t, r)
		wantURLs(t, r, releaseURL, githubURL)
	})
	t.Run("both downloads fail", func(t *testing.T) {
		r := run(t, "", "", releaseSum, fallbackSum, false)
		wantFailed(t, r)
		wantURLs(t, r, releaseURL, githubURL)
	})
	t.Run("release checksum mismatch never falls back", func(t *testing.T) {
		// Any served file whose sum is not the release pin: a bad release
		// archive is a failure, never a reason to try the fallback.
		r := run(t, fallbackArchive, fallbackArchive, strings.Repeat("0", 64), fallbackSum, false)
		wantFailed(t, r)
		wantURLs(t, r, releaseURL)
		for _, u := range r.urls {
			if u == githubURL {
				t.Errorf("a bad release archive fell back to %s", githubURL)
			}
		}
	})
}
