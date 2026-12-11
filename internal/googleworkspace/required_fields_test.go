package googleworkspace

import (
	"slices"
	"strings"
	"testing"
)

func TestMissingField(t *testing.T) {
	fields := []string{"/users/*/isAdmin", "/users/*/name/fullName"}
	for _, tc := range []struct {
		name, body, want string
	}{
		{"every user holds them", `{"users":[{"isAdmin":false,"name":{"fullName":"a"}},{"isAdmin":true,"name":{"fullName":"b"}}]}`, ""},
		{"one user leaves one out", `{"users":[{"isAdmin":false,"name":{"fullName":"a"}},{"name":{"fullName":"b"}}]}`, "/users/*/isAdmin"},
		{"a null counts as missing", `{"users":[{"isAdmin":null,"name":{"fullName":"a"}}]}`, "/users/*/isAdmin"},
		{"a parent left out is not checked", `{"users":[{"isAdmin":true}]}`, ""},
		{"an empty list passes", `{"users":[]}`, ""},
		{"no list passes", `{"kind":"admin#directory#users"}`, ""},
		{"a body that is not JSON passes", `<html>`, ""},
	} {
		if got := missingField([]byte(tc.body), fields); got != tc.want {
			t.Errorf("%s: missingField = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestMissingFieldAlternatives(t *testing.T) {
	fields := []string{"/parameters/*/" + parameterValue}
	for _, tc := range []struct {
		name, body, want string
	}{
		{"a string value", `{"parameters":[{"name":"visibility","value":"people_with_link"}]}`, ""},
		{"a false boolean", `{"parameters":[{"name":"primary_event","boolValue":false}]}`, ""},
		{"a list of values", `{"parameters":[{"name":"scope","multiValue":["a"]}]}`, ""},
		{"no value", `{"parameters":[{"name":"visibility"}]}`, fields[0]},
		{"a null value", `{"parameters":[{"name":"visibility","value":null}]}`, fields[0]},
		{"an empty list of values", `{"parameters":[{"name":"scope","multiValue":[]}]}`, fields[0]},
	} {
		if got := missingField([]byte(tc.body), fields); got != tc.want {
			t.Errorf("%s: missingField = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestRequiredFieldsAreNamedOperations(t *testing.T) {
	ops := []string{
		OpCustomersGet, OpUsersList, OpRolesList, OpRoleAssignmentsList, OpUserAssignmentsList, OpGroupsList,
		OpMembersList, OpOrgUnitsList, OpMobileDevicesList, OpChromeOSDevicesList, OpDomainsList, OpUsageReportGet,
		OpUserUsageReportGet, OpActivitiesList, OpAccessEventsList, OpGroupSettingsGet, OpSAMLProfilesList,
		OpSSOAssignmentsList, OpPoliciesList, OpAccessPoliciesList, OpAccessLevelsList, OpVaultMattersList, OpVaultHoldsList,
	}
	for op, fields := range RequiredFields() {
		if !slices.Contains(ops, op) {
			t.Errorf("%s is not an operation the client names", op)
		}
		for _, f := range fields {
			if !strings.HasPrefix(f, "/") || strings.HasSuffix(f, "/") {
				t.Errorf("%s: %s is not a pattern such as /users/*/isAdmin", op, f)
			}
		}
	}
}
