// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package pxe

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// DefaultStateFile is the PXE state file when the pxe: section names none.
const DefaultStateFile = "/var/lib/trusted-platform/pxe/state.json"

// StatePath returns the state file the section names, or DefaultStateFile.
func (d *DaemonConfig) StatePath() string {
	if d == nil || d.StateFile == "" {
		return DefaultStateFile
	}
	return d.StateFile
}

// stateFileVersion is the format of the PXE state file.
const stateFileVersion = 1

// stateFile is the on-disk form of the state manager.
type stateFile struct {
	Version int           `json:"version"`
	Devices []*DeviceInfo `json:"devices"`
}

// NewPersistentStateManager returns a state manager that writes every
// change through to path and starts from the devices path holds, so the
// provisioning state and IDevID binding of each device survive a daemon
// restart (#2590 Codex item 5). A missing file starts empty; a file that
// cannot be read or parsed is an error rather than a silent reset.
func NewPersistentStateManager(path string) (*StateManager, error) {
	if path == "" {
		return nil, ErrInvalidConfiguration{Field: "pxe.state-file", Reason: "is required"}
	}
	sm := newStateManager(time.Now)
	data, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, fmt.Errorf("pxe: read state file %s: %w", path, err)
	default:
		var f stateFile
		if err := json.Unmarshal(data, &f); err != nil {
			return nil, fmt.Errorf("pxe: parse state file %s: %w", path, err)
		}
		if f.Version != stateFileVersion {
			return nil, fmt.Errorf("pxe: state file %s has version %d, want %d", path, f.Version, stateFileVersion)
		}
		for _, d := range f.Devices {
			if err := sm.Register(d); err != nil {
				return nil, fmt.Errorf("pxe: restore device from %s: %w", path, err)
			}
		}
	}
	// Set after the restore so it writes nothing back.
	sm.path = path
	return sm, nil
}

// persist writes the candidate device set to the state file, atomically,
// when the manager has one: the stored devices with id replaced by next, or
// removed when next is nil. The caller holds saveMu and publishes the change
// in memory only after persist returned nil, so a failed write leaves memory
// and disk on the same state (#2590 review round 2).
func (sm *StateManager) persist(id string, next *DeviceInfo) error {
	if sm.path == "" {
		return nil
	}

	f := stateFile{Version: stateFileVersion, Devices: []*DeviceInfo{}}
	sm.devices.Range(func(k, v any) bool {
		if k.(string) != id {
			f.Devices = append(f.Devices, v.(*deviceEntry).device)
		}
		return true
	})
	if next != nil {
		f.Devices = append(f.Devices, next)
	}
	sort.Slice(f.Devices, func(i, j int) bool { return f.Devices[i].ID < f.Devices[j].ID })
	data, err := json.Marshal(f)
	if err != nil {
		return fmt.Errorf("pxe: encode state: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(sm.path), 0o700); err != nil {
		return fmt.Errorf("pxe: create state directory: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(sm.path), ".pxe-state-*")
	if err != nil {
		return fmt.Errorf("pxe: write state: %w", err)
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("pxe: write state: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("pxe: write state: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("pxe: write state: %w", err)
	}
	if err := os.Rename(tmp.Name(), sm.path); err != nil {
		return fmt.Errorf("pxe: write state: %w", err)
	}
	return nil
}
