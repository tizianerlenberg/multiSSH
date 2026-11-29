//go:build !linux && !darwin && !windows

package main

func runUpdateSupervisor(_, _ bool, _, _, _ string) (func(string), error) {
	return nil, nil
}
