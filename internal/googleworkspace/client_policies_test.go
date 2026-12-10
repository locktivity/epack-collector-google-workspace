package googleworkspace

import (
	"testing"

	"github.com/locktivity/epack/componentsdk"
	cloudidentity "google.golang.org/api/cloudidentity/v1"
)

func testPolicy(name, kind, orgUnit, group string) *cloudidentity.Policy {
	return &cloudidentity.Policy{
		Name:        name,
		Type:        kind,
		PolicyQuery: &cloudidentity.PolicyQuery{OrgUnit: orgUnit, Group: group},
		Setting:     &cloudidentity.Setting{Type: "settings/security.password", Value: []byte(`{}`)},
	}
}

func TestInForceDropsOnlyDefaultsAnAdminPolicyOverrides(t *testing.T) {
	got, err := inForce([]*cloudidentity.Policy{
		testPolicy("policies/admin-root", "ADMIN", "orgUnits/root", ""),
		testPolicy("policies/default-root", "SYSTEM", "orgUnits/root", ""),
		testPolicy("policies/default-root-licensed", "SYSTEM", "orgUnits/root", ""),
		testPolicy("policies/default-other", "SYSTEM", "orgUnits/03ph8a2z2", ""),
		testPolicy("policies/admin-group", "ADMIN", "", "groups/01abc23d"),
		testPolicy("policies/default-group", "SYSTEM", "", "groups/01abc23d"),
		testPolicy("policies/admin-group-in-unit", "ADMIN", "orgUnits/03ph8a2z3", "groups/01abc23d"),
		testPolicy("policies/default-unit", "SYSTEM", "orgUnits/03ph8a2z3", ""),
	})
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, p := range got {
		names = append(names, p.Name)
	}
	want := []string{
		"policies/admin-root",
		"policies/default-other",
		"policies/admin-group",
		"policies/default-group",
		"policies/admin-group-in-unit",
		"policies/default-unit",
	}
	if len(names) != len(want) {
		t.Fatalf("kept %v, want %v", names, want)
	}
	for i := range want {
		if names[i] != want[i] {
			t.Fatalf("kept %v, want %v", names, want)
		}
	}
}

func TestInForceFailsWithoutTypeOrTarget(t *testing.T) {
	cases := map[string]*cloudidentity.Policy{
		"no type":    testPolicy("policies/a", "", "orgUnits/root", ""),
		"other type": testPolicy("policies/a", "POLICY_TYPE_UNSPECIFIED", "orgUnits/root", ""),
		"no target":  testPolicy("policies/a", "ADMIN", "", ""),
		"no query":   {Name: "policies/a", Type: "SYSTEM", Setting: &cloudidentity.Setting{Type: "settings/security.password", Value: []byte(`{}`)}},
	}
	for name, policy := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := inForce([]*cloudidentity.Policy{testPolicy("policies/admin", "ADMIN", "orgUnits/root", ""), policy})
			if code := componentsdk.Classify(err); code != componentsdk.CodeInvalidResponse {
				t.Fatalf("err = %v, want invalid_response", err)
			}
		})
	}
}
