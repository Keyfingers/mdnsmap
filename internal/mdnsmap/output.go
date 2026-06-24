package mdnsmap

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
)

func WriteJSON(w io.Writer, result Result) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(result)
}

func WriteText(w io.Writer, result Result) error {
	if _, err := fmt.Fprintln(w, "services:"); err != nil {
		return err
	}
	for _, service := range result.Services {
		header := serviceHeader(service)
		if _, err := fmt.Fprintf(w, "%s:\n%s\n", header, service.Banner); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintln(w, "answers:"); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, "PTR:"); err != nil {
		return err
	}
	ptr := append([]string(nil), result.Answers.PTR...)
	sort.Strings(ptr)
	for _, answer := range ptr {
		if _, err := fmt.Fprintln(w, answer); err != nil {
			return err
		}
	}
	return nil
}

func serviceHeader(service Service) string {
	if service.Port == 0 {
		return service.Service
	}
	proto := service.Protocol
	if proto == "" {
		proto = "tcp"
	}
	return fmt.Sprintf("%d/%s %s", service.Port, proto, service.Service)
}
