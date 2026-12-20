package output

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// StreamAtomic keeps batch output bounded in memory. Even replacements are
// private: results may contain personal data.
func StreamAtomic(path string, write func(io.Writer) error) (err error) {
	if path == "" {
		return errors.New("output path is empty")
	}
	clean := filepath.Clean(path)
	dir, base := filepath.Dir(clean), filepath.Base(clean)
	if info, statErr := os.Stat(path); statErr == nil && info.IsDir() {
		return fmt.Errorf("%s is a directory", path)
	}
	tmp, err := os.CreateTemp(dir, "."+base+".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() {
		if err != nil {
			tmp.Close()
			os.Remove(name)
		}
	}()
	if err = tmp.Chmod(0o600); err != nil {
		return err
	}
	if err = write(tmp); err != nil {
		return err
	}
	if err = tmp.Sync(); err != nil {
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	if err = os.Rename(name, path); err != nil {
		return err
	}
	// Persist the rename. Some platforms can't open directories; that only
	// weakens durability after a crash, so it isn't reported.
	if d, dirErr := os.Open(dir); dirErr == nil {
		d.Sync()
		d.Close()
	}
	return nil
}
