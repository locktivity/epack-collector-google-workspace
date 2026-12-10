package googleworkspace

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"golang.org/x/oauth2"

	"github.com/locktivity/epack/componentsdk"
)

// policyServer answers the Policy API with policies, each of settingType and
// with the value given, and checks the filter names that setting type.
func policyServer(t *testing.T, settingType string, values ...map[string]any) func(http.ResponseWriter, *http.Request) {
	t.Helper()
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/policies" {
			return
		}
		if got, want := r.URL.Query().Get("filter"), "setting.type.matches('^settings/"+settingType+"$') && customer == \"customers/C01abc23d\""; got != want {
			t.Fatalf("filter = %q, want %q", got, want)
		}
		policies := make([]map[string]any, 0, len(values))
		for _, value := range values {
			policies = append(policies, map[string]any{
				"name":        "policies/aaaaaaaa",
				"type":        "ADMIN",
				"policyQuery": map[string]any{"orgUnit": "orgUnits/03ph8a2z1x9y7w6"},
				"setting":     map[string]any{"type": "settings/" + settingType, "value": value},
			})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"policies": policies})
	}
}

func TestAPIClientListSessionPolicies(t *testing.T) {
	client := newTestClient(t, policyServer(t, "security.session_controls",
		map[string]any{"webSessionDuration": "1209600s"}, map[string]any{"webSessionDuration": "43200.5s"}))
	var got []SessionPolicy
	err := client.ListSessionPolicies(context.Background(), "C01abc23d", func(policies []SessionPolicy) error {
		got = append(got, policies...)
		return nil
	})
	if err != nil {
		t.Fatalf("ListSessionPolicies() error = %v", err)
	}
	if len(got) != 2 || got[0].WebSessionSeconds != 1209600 || got[1].WebSessionSeconds != 43200.5 {
		t.Fatalf("policies = %+v, want 1209600 and 43200.5 seconds", got)
	}
}

// A policy whose session length is missing has no length to read, so the
// read fails as an invalid response.
func TestAPIClientListSessionPoliciesRejectsAPolicyWithoutALength(t *testing.T) {
	for _, value := range []map[string]any{{}, {"webSessionDuration": "0s"}, {"webSessionDuration": "a day"}} {
		client := newTestClient(t, policyServer(t, "security.session_controls", value))
		err := client.ListSessionPolicies(context.Background(), "C01abc23d", func([]SessionPolicy) error { return nil })
		if code := componentsdk.Classify(err); code != componentsdk.CodeInvalidResponse {
			t.Errorf("value %v: error %v has code %q, want invalid_response", value, err, code)
		}
	}
}

// The JSON leaves out allowLessSecureApps when it is false.
func TestAPIClientListLessSecureAppsPolicies(t *testing.T) {
	client := newTestClient(t, policyServer(t, "security.less_secure_apps", map[string]any{}, map[string]any{"allowLessSecureApps": true}))
	var got []LessSecureAppsPolicy
	err := client.ListLessSecureAppsPolicies(context.Background(), "C01abc23d", func(policies []LessSecureAppsPolicy) error {
		got = append(got, policies...)
		return nil
	})
	if err != nil {
		t.Fatalf("ListLessSecureAppsPolicies() error = %v", err)
	}
	if len(got) != 2 || got[0].Allowed || !got[1].Allowed {
		t.Fatalf("policies = %+v, want the first to block and the second to allow", got)
	}
}

func TestNamesPermission(t *testing.T) {
	cases := []struct {
		name string
		body string
		want bool
	}{
		{"token without the scope", `{"error":{"code":403,"message":"Request had insufficient authentication scopes.","errors":[{"reason":"insufficientPermissions"}],"details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"ACCESS_TOKEN_SCOPE_INSUFFICIENT"}]}}`, true},
		{"missing IAM permission", `{"error":{"code":403,"status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"IAM_PERMISSION_DENIED"}]}}`, true},
		{"admin role without the privilege", `{"error":{"code":403,"message":"Not Authorized to access this resource/api","errors":[{"reason":"forbidden"}]}}`, false},
		{"API turned off", `{"error":{"code":403,"errors":[{"reason":"accessNotConfigured"}],"details":[{"reason":"SERVICE_DISABLED"}]}}`, false},
		{"no body", ``, false},
	}
	for _, tc := range cases {
		if got := NamesPermission(nil, []byte(tc.body)); got != tc.want {
			t.Errorf("%s: NamesPermission = %t, want %t", tc.name, got, tc.want)
		}
	}
}

func TestEveryWorkspaceCallDeclaresItsPermission(t *testing.T) {
	ops := []string{
		OpCustomersGet, OpUsersList, OpRolesList, OpRoleAssignmentsList, OpUserAssignmentsList, OpGroupsList, OpMembersList,
		OpOrgUnitsList, OpMobileDevicesList, OpChromeOSDevicesList, OpDomainsList, OpUsageReportGet, OpUserUsageReportGet,
		OpActivitiesList, OpAccessEventsList, OpGroupSettingsGet, OpSAMLProfilesList, OpSSOAssignmentsList, OpPoliciesList,
		OpAccessPoliciesList, OpAccessLevelsList, OpVaultMattersList, OpVaultHoldsList, OpSignJWT, OpImpersonate,
	}
	for _, op := range ops {
		permission := Permission(op)
		if permission == "" || strings.ContainsAny(permission, " \t") {
			t.Errorf("%s declares %q, want one permission with no spaces", op, permission)
		}
	}
	if got := Permission(OpPoliciesList); got != "https://www.googleapis.com/auth/cloud-identity.policies.readonly" {
		t.Errorf("%s declares %q, want the Policy API's read-only scope", OpPoliciesList, got)
	}
	for _, op := range []string{OpToken, OpSTSToken, OpGitHubIDToken} {
		if got := Permission(op); got != "" {
			t.Errorf("%s declares %q, want none", op, got)
		}
	}
}

type failingSource struct{ err error }

func (s failingSource) Token() (*oauth2.Token, error) { return nil, s.err }

// A surface whose delegation grant lacks its scope gets unauthorized_client
// from the token endpoint, and the failure names that scope.
func TestTokenFailureNamesTheDeniedScope(t *testing.T) {
	const scope = "https://www.googleapis.com/auth/cloud-identity.policies.readonly"
	denied := &TokenError{Host: "oauth2.googleapis.com", Status: http.StatusUnauthorized, OAuthCode: "unauthorized_client", rejects400: true}
	cases := []struct {
		name   string
		err    error
		scopes []string
		want   string
	}{
		{"grant without the scope", denied, []string{scope}, scope},
		{"rejected key", &TokenError{Host: "oauth2.googleapis.com", Status: http.StatusBadRequest, OAuthCode: "invalid_grant", rejects400: true}, []string{scope}, ""},
		{"token for two scopes", denied, []string{scope, "https://www.googleapis.com/auth/ediscovery.readonly"}, ""},
	}
	for _, tc := range cases {
		_, err := surfaceSource{src: failingSource{err: tc.err}, scopes: tc.scopes}.Token()
		var failure *tokenFailure
		if !errors.As(err, &failure) {
			t.Fatalf("%s: error %v is not a token failure", tc.name, err)
		}
		if got := failure.DeniedPermission(); got != tc.want {
			t.Errorf("%s: DeniedPermission = %q, want %q", tc.name, got, tc.want)
		}
	}
}

// Google leaves allowedSignInFactorSet out when it is ALL. Each policy keeps
// its targets and sort order, which place the users it applies to.
func TestAPIClientListFactorPolicies(t *testing.T) {
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if got, want := r.URL.Query().Get("filter"), "setting.type.matches('^settings/security.two_step_verification_enforcement_factor$') && customer == \"customers/C01abc23d\""; got != want {
			t.Fatalf("filter = %q, want %q", got, want)
		}
		_, _ = w.Write([]byte(`{"policies":[
			{"name":"policies/a","type":"ADMIN","policyQuery":{"orgUnit":"orgUnits/03ph8a2z3uc4wgg","sortOrder":202},"setting":{"type":"settings/security.two_step_verification_enforcement_factor","value":{"allowedSignInFactorSet":"ALL"}}},
			{"name":"policies/b","type":"ADMIN","policyQuery":{"orgUnit":"orgUnits/03ph8a2z3uc4wgg","group":"groups/02et92p01k9hqfa","sortOrder":204.5},"setting":{"type":"settings/security.two_step_verification_enforcement_factor","value":{"allowedSignInFactorSet":"PASSKEY_ONLY"}}},
			{"name":"policies/c","type":"ADMIN","policyQuery":{"orgUnit":"orgUnits/03ph8a2z1x9y7w6","sortOrder":203},"setting":{"type":"settings/security.two_step_verification_enforcement_factor","value":{}}}
		]}`))
	})
	var got []FactorPolicy
	err := client.ListFactorPolicies(context.Background(), "C01abc23d", func(policies []FactorPolicy) error {
		got = append(got, policies...)
		return nil
	})
	if err != nil {
		t.Fatalf("ListFactorPolicies() error = %v", err)
	}
	want := []FactorPolicy{
		{OrgUnit: "orgUnits/03ph8a2z3uc4wgg", SortOrder: 202, FactorSet: FactorSetAll},
		{OrgUnit: "orgUnits/03ph8a2z3uc4wgg", Group: "groups/02et92p01k9hqfa", SortOrder: 204.5, FactorSet: FactorSetPasskeyOnly},
		{OrgUnit: "orgUnits/03ph8a2z1x9y7w6", SortOrder: 203, FactorSet: FactorSetAll},
	}
	if len(got) != len(want) {
		t.Fatalf("policies = %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("policy %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

// A factor set the collector does not know could allow anything, so the
// read fails.
func TestAPIClientListFactorPoliciesRejectsAnUnknownSet(t *testing.T) {
	client := newTestClient(t, policyServer(t, "security.two_step_verification_enforcement_factor", map[string]any{"allowedSignInFactorSet": "PASSKEY_OR_CARRIER_PIGEON"}))
	err := client.ListFactorPolicies(context.Background(), "C01abc23d", func([]FactorPolicy) error { return nil })
	if code := componentsdk.Classify(err); code != componentsdk.CodeInvalidResponse {
		t.Fatalf("error %v has code %q, want invalid_response", err, code)
	}
}

func TestAPIClientGetUserUsageReport(t *testing.T) {
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if want := "/admin/reports/v1/usage/users/104857600000000000001/dates/2026-04-06"; r.URL.Path != want {
			t.Fatalf("path = %q, want %q", r.URL.Path, want)
		}
		if got := r.URL.Query().Get("parameters"); got != "accounts:num_passkeys_enrolled,accounts:num_security_keys" {
			t.Fatalf("parameters = %q", got)
		}
		if got := r.URL.Query().Get("customerId"); got != "C123" {
			t.Fatalf("customerId = %q, want C123", got)
		}
		_, _ = w.Write([]byte(`{"kind":"admin#reports#usageReports","usageReports":[{"date":"2026-04-06","entity":{"type":"USER"},"parameters":[{"name":"accounts:num_passkeys_enrolled","intValue":"1"},{"name":"accounts:num_security_keys","intValue":"2"}]}]}`))
	})
	report, err := client.GetUserUsageReport(context.Background(), "C123", "104857600000000000001", "2026-04-06")
	if err != nil {
		t.Fatalf("GetUserUsageReport() error = %v", err)
	}
	if report.NumPasskeysEnrolled != 1 || report.NumSecurityKeys != 2 || len(report.Missing) != 0 {
		t.Fatalf("report = %+v, want 1 passkey and 2 security keys", report)
	}
}

// A report with no row for the user lists every parameter as missing.
func TestAPIClientGetUserUsageReportWithoutARow(t *testing.T) {
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"kind":"admin#reports#usageReports"}`))
	})
	report, err := client.GetUserUsageReport(context.Background(), "C123", "104857600000000000001", "2026-04-06")
	if err != nil {
		t.Fatalf("GetUserUsageReport() error = %v", err)
	}
	if len(report.Missing) != len(userReportParameterNames) {
		t.Fatalf("Missing = %v, want every requested parameter", report.Missing)
	}
}
