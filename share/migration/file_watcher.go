package migration

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"
	log "github.com/sirupsen/logrus"

	"github.com/neuvector/neuvector/share/cluster"
)

const (
	fileWatchDebounce      = 2 * time.Second
	fileWatchRetryInterval = 30 * time.Second
)

type certReloadFunc = func(cacert []byte, cert []byte, key []byte) error

var internalCertWatchOnce sync.Once

// FileWatchEnabled reports whether the opt-in file watcher is requested.  It
// only applies when the internal certificate is supplied by the user (bring
// your own Secret or cert-manager), i.e. when the secret informer is not used.
func FileWatchEnabled() bool {
	return os.Getenv("INTERNAL_CERT_FILE_WATCH") != "" && os.Getenv("AUTO_INTERNAL_CERT") == ""
}

// StartInternalCertFileWatcher starts the watcher once per process, if enabled.
// It must be called after the cluster (Consul) has been started, because the
// Consul reload uses the running cluster configuration.  reloadConsul is false
// for a process that does not run its own Consul agent (an enforcer running
// together with a controller in the all-in-one image).
func StartInternalCertFileWatcher(ctx context.Context, reloadConsul bool) {
	if !FileWatchEnabled() {
		return
	}
	internalCertWatchOnce.Do(func() {
		var funcs []certReloadFunc
		if reloadConsul {
			funcs = append(funcs, func(cacert []byte, cert []byte, key []byte) error {
				log.Info("Reloading consul config")
				if err := cluster.Reload(nil); err != nil {
					return fmt.Errorf("failed to reload consul: %w", err)
				}
				return nil
			})
		}
		funcs = append(funcs, func(cacert []byte, cert []byte, key []byte) error {
			log.Info("Reloading gRPC servers/clients")
			if err := cluster.ReloadInternalCert(); err != nil {
				return fmt.Errorf("failed to reload gRPC's certificate: %w", err)
			}
			return nil
		})
		if err := WatchInternalCertFiles(ctx, funcs); err != nil {
			log.WithError(err).Error("failed to watch internal certificate files")
		}
	})
}

// WatchInternalCertFiles reloads the internal certificate when the files in
// cluster.InternalCertDir change.  Kubernetes updates a mounted Secret volume
// by atomically swapping the "..data" symlink, so the directory is watched
// instead of the individual files.
//
// A change is applied only if the new CA, certificate and key verify together
// (same checks as the secret informer).  Otherwise the certificate in use is
// kept and an error is logged.  If the files cannot be read or a reload step
// fails, the change is retried after a delay.
func WatchInternalCertFiles(ctx context.Context, reloadFuncs []func([]byte, []byte, []byte) error) error {
	return watchInternalCertDir(ctx, cluster.InternalCertDir, reloadFuncs, fileWatchDebounce, fileWatchRetryInterval)
}

func watchInternalCertDir(ctx context.Context, dir string, reloadFuncs []certReloadFunc, debounce, retry time.Duration) error {
	cacert, cert, key, err := readInternalCerts(dir)
	if err != nil {
		return fmt.Errorf("failed to read current internal certificates: %w", err)
	}
	last := certDigest(cacert, cert, key)

	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return fmt.Errorf("failed to create file watcher: %w", err)
	}
	if err := watcher.Add(dir); err != nil {
		_ = watcher.Close()
		return fmt.Errorf("failed to watch %s: %w", dir, err)
	}

	go func() {
		defer watcher.Close()
		timer := time.NewTimer(time.Hour)
		if !timer.Stop() {
			<-timer.C
		}
		defer timer.Stop()
		armed := false
		arm := func(d time.Duration) {
			if armed && !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(d)
			armed = true
		}
		for {
			select {
			case <-ctx.Done():
				return
			case _, ok := <-watcher.Events:
				if !ok {
					return
				}
				// Debounce: a Secret update touches several entries.
				arm(debounce)
			case err, ok := <-watcher.Errors:
				if !ok {
					return
				}
				log.WithError(err).Warn("internal certificate file watcher error")
			case <-timer.C:
				armed = false
				var again bool
				last, again = reloadFromDir(dir, last, reloadFuncs)
				if again {
					arm(retry)
				}
			}
		}
	}()

	log.WithField("dir", dir).Info("watching internal certificate files for changes")
	return nil
}

func readInternalCerts(dir string) (cacert []byte, cert []byte, key []byte, err error) {
	if cacert, err = os.ReadFile(path.Join(dir, cluster.InternalCACert)); err != nil {
		return nil, nil, nil, err
	}
	if cert, err = os.ReadFile(path.Join(dir, cluster.InternalCert)); err != nil {
		return nil, nil, nil, err
	}
	if key, err = os.ReadFile(path.Join(dir, cluster.InternalCertKey)); err != nil {
		return nil, nil, nil, err
	}
	return cacert, cert, key, nil
}

func certDigest(cacert, cert, key []byte) [sha256.Size]byte {
	h := sha256.New()
	for _, b := range [][]byte{cacert, cert, key} {
		_, _ = h.Write(b)
		_, _ = h.Write([]byte{0})
	}
	var out [sha256.Size]byte
	copy(out[:], h.Sum(nil))
	return out
}

// reloadFromDir returns the digest of the certificate now in use and whether
// the attempt should be retried later.
func reloadFromDir(dir string, last [sha256.Size]byte, reloadFuncs []certReloadFunc) ([sha256.Size]byte, bool) {
	cacert, cert, key, err := readInternalCerts(dir)
	if err != nil {
		log.WithError(err).Error("internal certificate files changed but cannot be read; keeping the current certificate")
		return last, true
	}
	cur := certDigest(cacert, cert, key)
	if cur == last {
		return last, false
	}
	if err := verifyCert(cacert, cert, key); err != nil {
		log.WithError(err).Error("internal certificate files changed but do not verify; keeping the current certificate")
		return last, false
	}
	log.Info("internal certificate files changed; reloading")
	for _, f := range reloadFuncs {
		if err := f(cacert, cert, key); err != nil {
			log.WithError(err).Error("failed to reload internal certificate")
			// Do not record the digest, so the retry runs every step again.
			return last, true
		}
	}
	log.Info("internal certificate reloaded from files")
	return cur, false
}
