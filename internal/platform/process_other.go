//go:build !(darwin && cgo) && !windows

package platform

import "errors"

func ScanSockets() ([]Socket, error) {
	return nil, errors.New("libproc is only available on macOS with cgo")
}
func ProcInfo(pid int) (Proc, error) {
	return Proc{}, errors.New("libproc is only available on macOS with cgo")
}
