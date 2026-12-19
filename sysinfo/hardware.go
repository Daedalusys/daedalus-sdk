// hardware.go ports sysinfo_server.py's hardware_info
// (read and aggregation of the CPU / memory / disk sections).
package sysinfo

import (
	"os"
	"strconv"
	"strings"
	"syscall"
)

// DiskUsage is the usage of one filesystem mount point (bytes), matching shutil.disk_usage's triple.
type DiskUsage struct {
	Total int64
	Used  int64
	Free  int64 // bavail * frsize: actually available to unprivileged users
}

// DiskUsageFunc is the injection signature for disk usage (production implementation: StatfsDiskUsage).
type DiskUsageFunc func(path string) (DiskUsage, error)

// StatfsDiskUsage replicates shutil.disk_usage via stdlib syscall.Statfs:
// os.statvfs f_frsize/f_blocks/f_bfree/f_bavail ↔ Statfs_t Frsize/Blocks/Bfree/Bavail
// (Go has no os.statvfs; equivalent implementation with zero new dependencies).
func StatfsDiskUsage(path string) (DiskUsage, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return DiskUsage{}, err
	}
	frsize := int64(st.Frsize)
	total := int64(st.Blocks) * frsize
	used := (int64(st.Blocks) - int64(st.Bfree)) * frsize
	free := int64(st.Bavail) * frsize
	return DiskUsage{Total: total, Used: used, Free: free}, nil
}

// HardwareInfo ports sysinfo_server.py's hardware_info: returns the three-level
// {"cpu": ..., "memory": ..., "disk": ...} structure; missing/error sections are replaced
// with {"error": ...} sub-dicts (keys and messages align verbatim with Python; read-error
// text is OS-native, the Go equivalent of Python str(e)).
func (s *Service) HardwareInfo() map[string]any {
	result := map[string]any{
		"cpu":    map[string]any{},
		"memory": map[string]any{},
		"disk":   map[string]any{},
	}

	if cpuPath := s.path("/proc/cpuinfo"); isRegularFile(cpuPath) {
		raw, err := os.ReadFile(cpuPath)
		if err != nil {
			result["cpu"] = map[string]any{"error": err.Error()}
		} else {
			model := ""
			haveModel := false // matches Python's "model_name is None" check
			cores := 0
			for _, line := range splitLines(string(raw)) {
				// "processor" prefix counts cores; the first "model name" line with ':' supplies the value, later lines do not overwrite.
				if strings.HasPrefix(line, "processor") {
					cores++
				} else if !haveModel && strings.HasPrefix(line, "model name") {
					if _, rest, ok := strings.Cut(line, ":"); ok {
						model = pyStrip(rest)
						haveModel = true
					}
				}
			}
			// model_name or "Unknown": empty string, like None, falls to "Unknown".
			if model == "" {
				model = "Unknown"
			}
			result["cpu"] = map[string]any{"model": model, "cores": cores}
		}
	} else {
		result["cpu"] = map[string]any{"error": "/proc/cpuinfo not available"}
	}

	if memPath := s.path("/proc/meminfo"); isRegularFile(memPath) {
		raw, err := os.ReadFile(memPath)
		if err != nil {
			result["memory"] = map[string]any{"error": err.Error()}
		} else {
			mem := map[string]any{}
			for _, line := range splitLines(string(raw)) {
				key, val, ok := strings.Cut(line, ":")
				if !ok {
					continue
				}
				key, val = pyStrip(key), pyStrip(val)
				switch key {
				case "MemTotal", "MemFree", "MemAvailable", "SwapTotal", "SwapFree":
					mem[key] = val
				}
			}
			result["memory"] = mem
		}
	} else {
		result["memory"] = map[string]any{"error": "/proc/meminfo not available"}
	}

	usage, err := s.disk("/")
	if err != nil {
		result["disk"] = map[string]any{"error": err.Error()}
		return result
	}
	const gib = 1024.0 * 1024.0 * 1024.0
	result["disk"] = map[string]any{
		"path":        "/",
		"total_bytes": usage.Total,
		"used_bytes":  usage.Used,
		"free_bytes":  usage.Free,
		"total_gb":    round2(float64(usage.Total) / gib),
		"used_gb":     round2(float64(usage.Used) / gib),
		"free_gb":     round2(float64(usage.Free) / gib),
	}
	return result
}

// round2 replicates Python round(x, 2). CPython round performs correct decimal rounding
// (ties-to-even) on the true binary double value; multiplying by 100 then flooring gets
// distorted by intermediate floating-point error (e.g. 2.675*100 lands exactly on 267.5
// and misjudges). Go's strconv.FormatFloat(v,'f',2,64) is exactly "preserve 2 decimals on
// the true double value, round half to even", matching CPython bit-for-bit, so we round
// through a decimal string.
func round2(v float64) float64 {
	r, err := strconv.ParseFloat(strconv.FormatFloat(v, 'f', 2, 64), 64)
	if err != nil {
		// NaN/±Inf: FormatFloat/ParseFloat round-trips losslessly, theoretically unreachable;
		// return as-is as a fallback, never panic.
		return v
	}
	return r
}
