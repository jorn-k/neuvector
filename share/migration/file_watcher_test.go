package migration

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/neuvector/neuvector/share/cluster"
)

// testPKI is a CA and a leaf in the shape NeuVector's internal certificate uses:
// CN and SAN "NeuVector", client and server auth.
type testPKI struct {
	ca, cert, key []byte
}

func newTestPKI(t *testing.T, caKey, leafKey crypto.Signer) testPKI {
	t.Helper()
	return newTestPKIFor(t, caKey, leafKey, cluster.InternalCertCN)
}

func newTestPKIFor(t *testing.T, caKey, leafKey crypto.Signer, name string) testPKI {
	t.Helper()
	serial := func() *big.Int {
		n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 100))
		if err != nil {
			t.Fatal(err)
		}
		return n.Add(n, big.NewInt(1))
	}
	now := time.Now().Add(-time.Hour)
	caTmpl := &x509.Certificate{
		SerialNumber: serial(), Subject: pkix.Name{CommonName: "test-ca"},
		NotBefore: now, NotAfter: now.AddDate(1, 0, 0), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: serial(), Subject: pkix.Name{CommonName: name},
		DNSNames: []string{name}, NotBefore: now, NotAfter: now.AddDate(1, 0, 0),
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, ca, leafKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	enc := func(typ string, der []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}) }
	return testPKI{ca: enc("CERTIFICATE", caDER), cert: enc("CERTIFICATE", leafDER), key: enc("PRIVATE KEY", keyDER)}
}

func ecdsaKey(t *testing.T) crypto.Signer {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func ecdsaPKI(t *testing.T) testPKI { return newTestPKI(t, ecdsaKey(t), ecdsaKey(t)) }

func writeCerts(t *testing.T, dir string, p testPKI) {
	t.Helper()
	for name, data := range map[string][]byte{cluster.InternalCACert: p.ca, cluster.InternalCert: p.cert, cluster.InternalCertKey: p.key} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// recorder is a reload function that records what it was called with.
type recorder struct {
	mu    sync.Mutex
	calls [][3][]byte
	fail  atomic.Int32 // number of upcoming calls that must fail
}

func (r *recorder) fn(ca, cert, key []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, [3][]byte{ca, cert, key})
	if r.fail.Load() > 0 {
		r.fail.Add(-1)
		return os.ErrInvalid
	}
	return nil
}

func (r *recorder) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.calls)
}

func (r *recorder) last() [3][]byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls[len(r.calls)-1]
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func digestOf(p testPKI) [32]byte { return certDigest(p.ca, p.cert, p.key) }

func TestVerifyCertAcceptsKeyTypes(t *testing.T) {
	rsaKey := func() crypto.Signer {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	mlKey := func() crypto.Signer {
		k, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	for name, p := range map[string]testPKI{
		"rsa":     newTestPKI(t, rsaKey(), rsaKey()),
		"ecdsa":   ecdsaPKI(t),
		"ml-dsa":  newTestPKI(t, mlKey(), mlKey()),
		"rsa->ml": newTestPKI(t, rsaKey(), mlKey()),
	} {
		if err := verifyCert(p.ca, p.cert, p.key); err != nil {
			t.Errorf("%s: verifyCert: %v", name, err)
		}
	}
}

func TestReloadFromDirUnchanged(t *testing.T) {
	dir := t.TempDir()
	p := ecdsaPKI(t)
	writeCerts(t, dir, p)
	r := &recorder{}
	got, again := reloadFromDir(dir, digestOf(p), []certReloadFunc{r.fn})
	if again || got != digestOf(p) || r.count() != 0 {
		t.Fatalf("unchanged files must not reload: again=%v calls=%d", again, r.count())
	}
}

func TestReloadFromDirApplies(t *testing.T) {
	dir := t.TempDir()
	old, next := ecdsaPKI(t), ecdsaPKI(t)
	writeCerts(t, dir, next)
	r1, r2 := &recorder{}, &recorder{}
	got, again := reloadFromDir(dir, digestOf(old), []certReloadFunc{r1.fn, r2.fn})
	if again || got != digestOf(next) {
		t.Fatalf("expected the new digest to be recorded: again=%v", again)
	}
	if r1.count() != 1 || r2.count() != 1 {
		t.Fatalf("each reload step must run once, got %d and %d", r1.count(), r2.count())
	}
	if c := r1.last(); string(c[0]) != string(next.ca) || string(c[1]) != string(next.cert) || string(c[2]) != string(next.key) {
		t.Fatal("reload step did not receive the new files")
	}
}

func TestReloadFromDirRejectsInvalid(t *testing.T) {
	good, other := ecdsaPKI(t), ecdsaPKI(t)
	wrongName := newTestPKIFor(t, ecdsaKey(t), ecdsaKey(t), "someone-else")
	cases := map[string]testPKI{
		"key does not match the certificate": {ca: other.ca, cert: other.cert, key: good.key},
		"certificate not signed by the CA":   {ca: good.ca, cert: other.cert, key: other.key},
		"garbage certificate":                {ca: other.ca, cert: []byte("not a cert"), key: other.key},
		"garbage CA":                         {ca: []byte("not a ca"), cert: other.cert, key: other.key},
		"empty key":                          {ca: other.ca, cert: other.cert, key: nil},
		"certificate for another name":       wrongName,
	}
	for name, bad := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			writeCerts(t, dir, bad)
			r := &recorder{}
			got, again := reloadFromDir(dir, digestOf(good), []certReloadFunc{r.fn})
			if again {
				t.Error("an invalid certificate must not be retried until the files change")
			}
			if got != digestOf(good) {
				t.Error("digest of the certificate in use must not change")
			}
			if r.count() != 0 {
				t.Error("reload must not run for an invalid certificate")
			}
		})
	}
}

func TestReloadFromDirRetriesOnReloadFailure(t *testing.T) {
	dir := t.TempDir()
	old, next := ecdsaPKI(t), ecdsaPKI(t)
	writeCerts(t, dir, next)
	first, second := &recorder{}, &recorder{}
	second.fail.Store(1)
	funcs := []certReloadFunc{first.fn, second.fn}

	got, again := reloadFromDir(dir, digestOf(old), funcs)
	if !again || got != digestOf(old) {
		t.Fatalf("failed reload must keep the old digest and ask for a retry: again=%v", again)
	}
	got, again = reloadFromDir(dir, got, funcs)
	if again || got != digestOf(next) {
		t.Fatalf("retry must succeed: again=%v", again)
	}
	if first.count() != 2 || second.count() != 2 {
		t.Fatalf("the retry must run every step again, got %d and %d", first.count(), second.count())
	}
}

func TestReloadFromDirReadErrorRetries(t *testing.T) {
	dir := t.TempDir() // no files
	old := ecdsaPKI(t)
	r := &recorder{}
	got, again := reloadFromDir(dir, digestOf(old), []certReloadFunc{r.fn})
	if !again || got != digestOf(old) || r.count() != 0 {
		t.Fatalf("unreadable files must keep the certificate and retry: again=%v", again)
	}
}

func TestWatchAppliesChangeOnce(t *testing.T) {
	dir := t.TempDir()
	old, next := ecdsaPKI(t), ecdsaPKI(t)
	writeCerts(t, dir, old)
	r := &recorder{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := watchInternalCertDir(ctx, dir, []certReloadFunc{r.fn}, 100*time.Millisecond, time.Hour); err != nil {
		t.Fatal(err)
	}
	// The three files are written one after another; the debounce must coalesce them.
	writeCerts(t, dir, next)
	waitFor(t, "reload", func() bool { return r.count() >= 1 })
	time.Sleep(400 * time.Millisecond)
	if r.count() != 1 {
		t.Fatalf("expected exactly one reload, got %d", r.count())
	}
	if c := r.last(); string(c[1]) != string(next.cert) {
		t.Fatal("reload did not see the new certificate")
	}
}

func TestWatchIgnoresInvalidThenAppliesValid(t *testing.T) {
	dir := t.TempDir()
	good, next, other := ecdsaPKI(t), ecdsaPKI(t), ecdsaPKI(t)
	writeCerts(t, dir, good)
	r := &recorder{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := watchInternalCertDir(ctx, dir, []certReloadFunc{r.fn}, 50*time.Millisecond, time.Hour); err != nil {
		t.Fatal(err)
	}
	writeCerts(t, dir, testPKI{ca: next.ca, cert: next.cert, key: other.key}) // mismatched key
	time.Sleep(400 * time.Millisecond)
	if r.count() != 0 {
		t.Fatal("a mismatched key must not be applied")
	}
	writeCerts(t, dir, next)
	waitFor(t, "reload of the corrected files", func() bool { return r.count() == 1 })
}

func TestWatchRestoringTheSameFilesDoesNotReload(t *testing.T) {
	dir := t.TempDir()
	a, b := ecdsaPKI(t), ecdsaPKI(t)
	writeCerts(t, dir, a)
	r := &recorder{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := watchInternalCertDir(ctx, dir, []certReloadFunc{r.fn}, 50*time.Millisecond, time.Hour); err != nil {
		t.Fatal(err)
	}
	writeCerts(t, dir, b)
	waitFor(t, "first reload", func() bool { return r.count() == 1 })
	// A rejected change followed by restoring what is already loaded must be a no-op.
	writeCerts(t, dir, testPKI{ca: a.ca, cert: a.cert, key: b.key})
	time.Sleep(300 * time.Millisecond)
	writeCerts(t, dir, b)
	time.Sleep(300 * time.Millisecond)
	if r.count() != 1 {
		t.Fatalf("expected no additional reload, got %d", r.count())
	}
}

// Kubernetes updates a mounted Secret by writing a new timestamped directory
// and atomically renaming a ..data symlink over the old one.
func TestWatchKubeletSymlinkSwap(t *testing.T) {
	dir := t.TempDir()
	old, next := ecdsaPKI(t), ecdsaPKI(t)
	mkRevision := func(name string, p testPKI) {
		rev := filepath.Join(dir, name)
		if err := os.Mkdir(rev, 0o755); err != nil {
			t.Fatal(err)
		}
		writeCerts(t, rev, p)
	}
	mkRevision("..rev1", old)
	if err := os.Symlink("..rev1", filepath.Join(dir, "..data")); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{cluster.InternalCACert, cluster.InternalCert, cluster.InternalCertKey} {
		if err := os.Symlink(filepath.Join("..data", n), filepath.Join(dir, n)); err != nil {
			t.Fatal(err)
		}
	}
	r := &recorder{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := watchInternalCertDir(ctx, dir, []certReloadFunc{r.fn}, 50*time.Millisecond, time.Hour); err != nil {
		t.Fatal(err)
	}
	mkRevision("..rev2", next)
	if err := os.Symlink("..rev2", filepath.Join(dir, "..data_tmp")); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(dir, "..data_tmp"), filepath.Join(dir, "..data")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "reload after symlink swap", func() bool { return r.count() == 1 })
	if c := r.last(); string(c[1]) != string(next.cert) {
		t.Fatal("reload did not see the new certificate")
	}
}

func TestWatchRetriesAfterFailureWithoutNewEvent(t *testing.T) {
	dir := t.TempDir()
	old, next := ecdsaPKI(t), ecdsaPKI(t)
	writeCerts(t, dir, old)
	r := &recorder{}
	r.fail.Store(1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := watchInternalCertDir(ctx, dir, []certReloadFunc{r.fn}, 30*time.Millisecond, 100*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	writeCerts(t, dir, next)
	waitFor(t, "retry after a failed reload", func() bool { return r.count() >= 2 })
	time.Sleep(400 * time.Millisecond)
	if r.count() != 2 {
		t.Fatalf("expected one failure and one successful retry, got %d calls", r.count())
	}
}

func TestWatchStopsOnContextCancel(t *testing.T) {
	dir := t.TempDir()
	old, next := ecdsaPKI(t), ecdsaPKI(t)
	writeCerts(t, dir, old)
	r := &recorder{}
	ctx, cancel := context.WithCancel(context.Background())
	if err := watchInternalCertDir(ctx, dir, []certReloadFunc{r.fn}, 50*time.Millisecond, time.Hour); err != nil {
		t.Fatal(err)
	}
	cancel()
	time.Sleep(100 * time.Millisecond)
	writeCerts(t, dir, next)
	time.Sleep(400 * time.Millisecond)
	if r.count() != 0 {
		t.Fatal("no reload may happen after the context is cancelled")
	}
}

func TestWatchFailsWhenFilesAreMissing(t *testing.T) {
	if err := watchInternalCertDir(context.Background(), t.TempDir(), nil, time.Second, time.Second); err == nil {
		t.Fatal("expected an error when the certificate files cannot be read at start")
	}
}

func TestFileWatchEnabled(t *testing.T) {
	cases := []struct {
		watch, auto string
		want        bool
	}{
		{"", "", false},
		{"1", "", true},
		{"1", "1", false}, // built-in mode uses the secret informer
		{"", "1", false},
	}
	for _, c := range cases {
		t.Setenv("INTERNAL_CERT_FILE_WATCH", c.watch)
		t.Setenv("AUTO_INTERNAL_CERT", c.auto)
		if got := FileWatchEnabled(); got != c.want {
			t.Errorf("watch=%q auto=%q: got %v, want %v", c.watch, c.auto, got, c.want)
		}
	}
}
