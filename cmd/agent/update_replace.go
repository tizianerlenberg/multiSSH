package main

import (
	"errors"
	"fmt"
	"os"
)

// The candidate has already registered. Keep the old image at .prev so it
// can be restored if the second rename fails.
func replaceWindowsRelease(exe, staged, previous string, rename func(string, string) error) error {
	parked := staged + ".prev"
	if err := rename(previous, parked); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("move older backup aside: %w", err)
	}
	if err := rename(exe, previous); err != nil {
		return errors.Join(fmt.Errorf("save known-good image: %w", err), restoreOlderBackup(parked, previous, rename))
	}
	if err := rename(staged, exe); err != nil {
		if restoreErr := rename(previous, exe); restoreErr != nil {
			return errors.Join(fmt.Errorf("install candidate: %w", err), fmt.Errorf("restore known-good image from %s: %w", previous, restoreErr))
		}
		return errors.Join(fmt.Errorf("install candidate: %w", err), restoreOlderBackup(parked, previous, rename))
	}
	// The parked image is dispensable. A direct supervisor may still be
	// mapped to it, in which case Windows leaves it in place.
	os.Remove(parked)
	return nil
}

func restoreOlderBackup(parked, previous string, rename func(string, string) error) error {
	if err := rename(parked, previous); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("restore older backup: %w", err)
	}
	return nil
}
