package integrations

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
)

// GenerateAll writes every target under outDir/<target>/. With dryRun it
// only reports the changes it would make.
func GenerateAll(outDir string, dryRun bool) ([]FileChange, error) {
	var all []FileChange
	for _, t := range Targets() {
		changes, err := InstallTarget(t, filepath.Join(outDir, t), dryRun)
		all = append(all, changes...)
		if err != nil {
			return all, err
		}
	}
	return all, nil
}

// InstallTarget writes one target's files into destDir, leaving identical
// files untouched. With dryRun it writes nothing and reports what it would do.
func InstallTarget(target, destDir string, dryRun bool) ([]FileChange, error) {
	files, err := Files(target)
	if err != nil {
		return nil, err
	}
	if destDir == "" {
		return nil, fmt.Errorf("destination directory is empty")
	}
	changes := make([]FileChange, 0, len(files))
	for _, f := range files {
		path := filepath.Join(destDir, filepath.FromSlash(f.Path))
		status := StatusCreate
		switch existing, err := os.ReadFile(path); {
		case err == nil && bytes.Equal(existing, f.Content):
			status = StatusUnchanged
		case err == nil:
			status = StatusUpdate
		case !os.IsNotExist(err):
			return changes, err
		}
		changes = append(changes, FileChange{target, path, f.Path, status, len(f.Content), dryRun})
		if dryRun || status == StatusUnchanged {
			continue
		}
		if err := writeAtomic(path, f.Content); err != nil {
			return changes, err
		}
	}
	return changes, nil
}

func writeAtomic(path string, data []byte) (err error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			tmp.Close()
			os.Remove(tmp.Name())
		}
	}()
	if err = tmp.Chmod(0o644); err != nil {
		return err
	}
	if _, err = tmp.Write(data); err != nil {
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
