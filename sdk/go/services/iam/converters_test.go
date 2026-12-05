package iam

import (
	"testing"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// TestGroupFromProto_MembersUnavailable: the reason the members are not the
// group's member list is kept, so a caller never reads an empty list as a
// group with no members.
func TestGroupFromProto_MembersUnavailable(t *testing.T) {
	g := GroupFromProto(&platformv1.IAMGroup{Id: "ops", MembersUnavailable: "member lookup timed out"})
	if g.MembersUnavailable != "member lookup timed out" {
		t.Fatalf("MembersUnavailable = %q, want the proto reason", g.MembersUnavailable)
	}

	g = GroupFromProto(&platformv1.IAMGroup{Id: "ops", Members: []string{"alice"}})
	if g.MembersUnavailable != "" || len(g.Members) != 1 {
		t.Fatalf("listed group = %+v, want its member and no reason", g)
	}
}
