package mdnsmap

import (
	"fmt"
	"strconv"
	"strings"
)

type PortRange struct {
	Start int
	End   int
}

type PortFilter struct {
	Ranges []PortRange
}

func ParsePortFilter(input string) (PortFilter, error) {
	input = strings.TrimSpace(input)
	if input == "" {
		return PortFilter{}, fmt.Errorf("port range is required")
	}

	var filter PortFilter
	for _, part := range strings.Split(input, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}

		var start, end int
		if strings.Contains(part, "-") {
			bounds := strings.SplitN(part, "-", 2)
			if len(bounds) != 2 {
				return PortFilter{}, fmt.Errorf("invalid port range %q", part)
			}
			var err error
			start, err = strconv.Atoi(strings.TrimSpace(bounds[0]))
			if err != nil {
				return PortFilter{}, fmt.Errorf("invalid port %q: %w", bounds[0], err)
			}
			end, err = strconv.Atoi(strings.TrimSpace(bounds[1]))
			if err != nil {
				return PortFilter{}, fmt.Errorf("invalid port %q: %w", bounds[1], err)
			}
		} else {
			port, err := strconv.Atoi(part)
			if err != nil {
				return PortFilter{}, fmt.Errorf("invalid port %q: %w", part, err)
			}
			start, end = port, port
		}

		if start < 1 || end > 65535 || start > end {
			return PortFilter{}, fmt.Errorf("invalid port range %q", part)
		}
		filter.Ranges = append(filter.Ranges, PortRange{Start: start, End: end})
	}

	if len(filter.Ranges) == 0 {
		return PortFilter{}, fmt.Errorf("port range is required")
	}
	return filter, nil
}

func (f PortFilter) Contains(port int) bool {
	for _, r := range f.Ranges {
		if port >= r.Start && port <= r.End {
			return true
		}
	}
	return false
}
