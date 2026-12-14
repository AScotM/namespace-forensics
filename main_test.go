package main

import "testing"

func TestCapabilities(t *testing.T) {
	c := decodeCaps("200001")
	if len(c) != 2 || c[0] != "CAP_CHOWN" || c[1] != "CAP_SYS_ADMIN" {
		t.Fatalf("unexpected capabilities: %v", c)
	}
}
func TestMissingUserNamespace(t *testing.T) {
	p := Process{PID: 42, ContainerHint: "podman", Namespaces: map[string]string{}}
	for _, f := range findings([]Process{p}, map[string]string{}) {
		if f.Code == "SHARED_USER_NS" {
			t.Fatal("missing namespaces are not shared")
		}
	}
}
func TestPIDReuse(t *testing.T) {
	a := Snapshot{Processes: []Process{{PID: 42, Name: "same", StartTime: "1"}}}
	b := Snapshot{Processes: []Process{{PID: 42, Name: "same", StartTime: "2"}}}
	d := compare(a, b)
	if len(d.Changes) != 1 || d.Changes[0].Kind != "process_replaced" {
		t.Fatalf("unexpected diff: %v", d)
	}
}
