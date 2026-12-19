// network.go ports sysinfo_server.py's network_status
// (`ip -j addr show` → `ip addr show` → /proc/net/dev, three-level fallback).
package sysinfo

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// NetworkStatus ports sysinfo_server.py's network_status.
// Three-level fallback order matches Python entry by entry; returned keys interfaces /
// raw_output / error are identical to Python.
func (s *Service) NetworkStatus(ctx context.Context) map[string]any {
	ctx, cancel := context.WithTimeout(ctx, execTimeout)
	defer cancel()

	// Python's outer try/except swallows both "command cannot start" and "JSON parse failure" and advances a level.
	stdout, _, code, execErr := s.exec(ctx, "ip", []string{"-j", "addr", "show"})
	if execErr == nil && code == 0 && stdout != "" {
		var parsed any
		if json.Unmarshal([]byte(stdout), &parsed) == nil {
			return map[string]any{"interfaces": parsed}
		}
	}

	stdout, _, code, execErr = s.exec(ctx, "ip", []string{"addr", "show"})
	if execErr == nil && code == 0 && stdout != "" {
		return map[string]any{"raw_output": pyStrip(stdout)}
	}

	if devPath := s.path("/proc/net/dev"); isRegularFile(devPath) {
		raw, err := os.ReadFile(devPath)
		if err != nil {
			// Go equivalent wrapper of f"Failed reading /proc/net/dev: {e}".
			return map[string]any{"error": fmt.Sprintf("Failed reading /proc/net/dev: %v", err)}
		}
		if parsed, err := parseNetDev(string(raw)); err != nil {
			return map[string]any{"error": fmt.Sprintf("Failed reading /proc/net/dev: %v", err)}
		} else {
			return map[string]any{"interfaces": parsed}
		}
	}

	return map[string]any{"error": "Unable to determine network status"}
}

// parseNetDev ports sysinfo_server.py's /proc/net/dev parsing: skip the first two header
// lines, split interface name and stats columns on the first ": ", take rx_bytes=stats[0],
// tx_bytes=stats[8] (default 0 when fewer columns, matching Python's len(stats) guard);
// integer parse failure propagates up, turned into the same error dict by the caller.
func parseNetDev(data string) (map[string]any, error) {
	interfaces := map[string]any{}
	lines := splitLines(data)
	// Python's lines[2:] slice is naturally empty for files with fewer than two lines; Go guards explicitly.
	if len(lines) <= 2 {
		return interfaces, nil
	}
	for _, line := range lines[2:] {
		line = pyStrip(line)
		if line == "" {
			continue
		}
		iface, statsStr, ok := strings.Cut(line, ":") // split(":", 1)
		if !ok {
			continue
		}
		stats := strings.Fields(statsStr) // split() on arbitrary whitespace
		entry := map[string]any{"rx_bytes": int64(0), "tx_bytes": int64(0)}
		if len(stats) > 0 {
			v, err := strconv.ParseInt(stats[0], 10, 64)
			if err != nil {
				// Go equivalent error for Python int(stats[0]) ValueError.
				return nil, fmt.Errorf("invalid stats value %q: %v", stats[0], err)
			}
			entry["rx_bytes"] = v
		}
		if len(stats) > 8 {
			v, err := strconv.ParseInt(stats[8], 10, 64)
			if err != nil {
				return nil, fmt.Errorf("invalid stats value %q: %v", stats[8], err)
			}
			entry["tx_bytes"] = v
		}
		interfaces[pyStrip(iface)] = entry
	}
	return interfaces, nil
}
