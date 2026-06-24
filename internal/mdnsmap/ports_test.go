package mdnsmap

import "testing"

func TestParsePortFilter(t *testing.T) {
	filter, err := ParsePortFilter("9, 445,5000-5001")
	if err != nil {
		t.Fatal(err)
	}
	for _, port := range []int{9, 445, 5000, 5001} {
		if !filter.Contains(port) {
			t.Fatalf("expected filter to contain %d", port)
		}
	}
	for _, port := range []int{8, 10, 4999, 5002} {
		if filter.Contains(port) {
			t.Fatalf("expected filter not to contain %d", port)
		}
	}
}

func TestParsePortFilterRejectsInvalidRange(t *testing.T) {
	if _, err := ParsePortFilter("5000-1"); err == nil {
		t.Fatal("expected invalid range error")
	}
	if _, err := ParsePortFilter("0"); err == nil {
		t.Fatal("expected invalid port error")
	}
}
