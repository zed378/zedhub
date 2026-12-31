package main

import (
	"encoding/json"
	"fmt"
	"path/filepath"

	"github.com/zed378/zedhub/internal/release"
)

const consoleLock = "console/package-lock.json"

// consoleLicenses returns the license files of the npm packages in the web
// console, if one of the programs embeds a built console. The installed
// packages must have the versions of the lockfile.
func consoleLicenses(binaries []string, lock, modules string) (map[string][]byte, error) {
	embedded := false
	for _, file := range binaries {
		found, err := release.EmbedsConsole(file)
		if err != nil {
			return nil, err
		}
		embedded = embedded || found
	}
	if !embedded {
		return nil, nil
	}
	packages, err := release.ReadConsoleRuntimePackages(lock)
	if err != nil {
		return nil, err
	}
	result := make(map[string][]byte)
	for _, p := range packages {
		dir := filepath.Join(modules, filepath.FromSlash(p.Name))
		b, err := readFile(filepath.Join(dir, "package.json"))
		if err != nil {
			return nil, fmt.Errorf("license of %s: %w; run scripts/console.sh build", p.Name, err)
		}
		var installed struct{ Version string }
		if err := json.Unmarshal(b, &installed); err != nil {
			return nil, err
		}
		if installed.Version != p.Version {
			return nil, fmt.Errorf("installed %s %s is not the locked version %s", p.Name, installed.Version, p.Version)
		}
		files, err := licenseFiles(dir)
		if err != nil {
			return nil, fmt.Errorf("npm package %s: %w", p.Name, err)
		}
		for _, name := range files {
			b, err := readFile(filepath.Join(dir, name))
			if err != nil {
				return nil, err
			}
			result["npm/"+p.Name+"@"+p.Version+"/"+name] = b
		}
	}
	return result, nil
}
