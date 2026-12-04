package dns64

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"time"
)

// LoadListFiles seeds each named list from a file before the first query.
// files maps a list name to the path as written in dns64.lists.<name>.file.
// configDir is the directory of the config file; a relative path is joined to it
// and an absolute path is used as given. A missing, unreadable, over-cap or
// rejected file (the same refusal as ParseList) is an error that names
// dns64.lists.<name> and the path. A name that no rule references is an error:
// the registry only holds names the rules use, so the seed would never match.
// The files are only read. now stamps loaded_at the same way an API load does.
func LoadListFiles(lists *Lists, files map[string]string, configDir string, now time.Time) error {
	if len(files) == 0 {
		return nil
	}
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, name := range names {
		path, err := resolveListPath(files[name], configDir)
		if err != nil {
			return fmt.Errorf("dns64.lists.%s: %w", name, err)
		}
		if lists == nil || !lists.Has(name) {
			return fmt.Errorf("dns64.lists.%s: no rule names this list", name)
		}
		if err := readAndLoad(lists, name, path, now); err != nil {
			return fmt.Errorf("dns64.lists.%s: %s: %w", name, path, err)
		}
	}
	return nil
}

// resolveListPath joins a relative file to configDir. An absolute file is cleaned and returned.
func resolveListPath(file, configDir string) (string, error) {
	if file == "" {
		return "", fmt.Errorf("file: required")
	}
	if filepath.IsAbs(file) {
		return filepath.Clean(file), nil
	}
	if configDir == "" {
		return "", fmt.Errorf("relative path %q needs the config file's directory", file)
	}
	return filepath.Clean(filepath.Join(configDir, file)), nil
}

// readAndLoad reads path with the PUT body cap, parses it with ParseList and swaps it in.
func readAndLoad(lists *Lists, name, path string, now time.Time) error {
	body, err := readListFile(path)
	if err != nil {
		return err
	}
	set, _, err := ParseList(body, MaxListDomains)
	if err != nil {
		return err
	}
	if _, ok := lists.Load(name, set, now); !ok {
		return fmt.Errorf("no rule names this list")
	}
	return nil
}

// readListFile reads path up to MaxListBody. A longer file is refused before parse,
// the same cap as PUT /v1/lists/<name>.
func readListFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	buf := make([]byte, MaxListBody+1)
	n, err := io.ReadFull(f, buf)
	if err == io.EOF || err == io.ErrUnexpectedEOF {
		return buf[:n], nil
	}
	if err != nil {
		return nil, err
	}
	return nil, fmt.Errorf("file exceeds %d bytes", MaxListBody)
}
