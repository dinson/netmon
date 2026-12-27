//go:build !darwin && !windows

package platform

func BundleOf(string) BundleInfo       { return BundleInfo{} }
func CodeSign(string) Signature        { return Signature{} }
func OSVersion() string                { return "" }
func HardwarePorts() map[string]string { return map[string]string{} }
