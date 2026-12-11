package collector

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/locktivity/epack-collector-google-workspace/internal/googleworkspace"
	"github.com/locktivity/epack/componentsdk"
	"github.com/locktivity/epack/componentsdk/collectortest"
)

var kitOperations = []string{
	googleworkspace.OpToken,
	googleworkspace.OpCustomersGet,
	googleworkspace.OpUsageReportGet,
	googleworkspace.OpUserUsageReportGet,
	googleworkspace.OpUsersList,
	googleworkspace.OpRolesList,
	googleworkspace.OpRoleAssignmentsList,
	googleworkspace.OpUserAssignmentsList,
	googleworkspace.OpAccessEventsList,
	googleworkspace.OpAccessPoliciesList,
	googleworkspace.OpAccessLevelsList,
	googleworkspace.OpGroupsList,
	googleworkspace.OpGroupSettingsGet,
	googleworkspace.OpMembersList,
	googleworkspace.OpOrgUnitsList,
	googleworkspace.OpMobileDevicesList,
	googleworkspace.OpChromeOSDevicesList,
	googleworkspace.OpActivitiesList,
	googleworkspace.OpDomainsList,
	googleworkspace.OpSAMLProfilesList,
	googleworkspace.OpSSOAssignmentsList,
	googleworkspace.OpPoliciesList,
	googleworkspace.OpVaultMattersList,
	googleworkspace.OpVaultHoldsList,
}

func kitConfig() map[string]any {
	return map[string]any{
		"admin_email":     kitAdminEmail,
		"organization_id": kitOrganizationID,
		"level":           "internal",
	}
}

func kitSecrets() map[string]string {
	return map[string]string{"GOOGLE_SERVICE_ACCOUNT_JSON": kitKeyJSON()}
}

// emptyList declares that a Cloud API's {} is its empty list: Cloud Identity,
// Access Context Manager, and Vault leave an empty list out of the answer.
// positions limits expect to faults at those positions, as Semantic's
// Positions does.
// noSSOAssignments is the SSO assignments call answered with no
// assignments. Every user then signs in with Google, so the MFA values are
// written.
var noSSOAssignments = collectortest.Semantic{
	Operation: googleworkspace.OpSSOAssignmentsList,
	Fault:     "empty-object",
	Meaning:   "no org unit or group signs in through a SAML profile",
	Expect:    map[string]map[string]any{idpPosturePath: {"/policy/mfa_required_coverage_pct": 33}},
}

func emptyList(op, meaning string, expect map[string]any, positions ...string) collectortest.Semantic {
	return collectortest.Semantic{
		Operation: op,
		Fault:     "empty-object",
		Meaning:   meaning,
		Expect:    map[string]map[string]any{detailedPath: expect},
		Positions: positions,
	}
}

// runKitTenant runs the collector at the internal level over the tenant's
// canned responses and returns the detailed artifact.
func runKitTenant(t *testing.T, tenant kitTenant) OrgPosture {
	t.Helper()
	replay, err := collectortest.NewReplay(collectortest.Scenario{Name: t.Name(), Responses: tenant.responses()})
	if err != nil {
		t.Fatal(err)
	}
	res := componentsdk.RunInProcess(Spec("test", "collectortest"), Run, componentsdk.InProcessOptions{
		Config:    kitConfig(),
		Secrets:   kitSecrets(),
		Transport: replay,
		Clock:     func() time.Time { return kitNow },
	})
	if res.ExitCode != 0 {
		t.Fatalf("run failed with exit %d: %s", res.ExitCode, res.Stderr)
	}
	for _, artifact := range res.Artifacts {
		if artifact.Path != detailedPath {
			continue
		}
		var posture OrgPosture
		if err := json.Unmarshal(artifact.Data, &posture); err != nil {
			t.Fatal(err)
		}
		return posture
	}
	t.Fatalf("the run wrote no %s", detailedPath)
	return OrgPosture{}
}

func kitSuite() collectortest.Suite {
	return collectortest.Suite{
		Spec:    Spec("test", "collectortest"),
		Run:     Run,
		Config:  kitConfig(),
		Secrets: kitSecrets(),
		Clock:   kitNow,
		Scenarios: []collectortest.Scenario{
			{
				Name:      "clean",
				Responses: cleanTenant().withCustomerKey(),
				// The normalized percentages are whole numbers, rounded down
				// where more is better and up where more is worse. One org
				// unit signs in through Okta, which decides its MFA, so the
				// MFA values are left out. The delegated admin's role can
				// update users, so they are privileged, and Okta could
				// decide their MFA too, so the phishing-resistant values are
				// left out as well. The delegated admin's role ends on a set
				// date, so the super admin is the one standing admin.
				Expect: map[string]map[string]any{idpPosturePath: {
					"/user_security/users_present":                                true,
					"/user_security/user_count":                                   6,
					"/user_security/inactive_pct":                                 34,
					"/user_security/weak_password_pct":                            13,
					"/user_security/mfa_coverage_pct":                             collectortest.Absent,
					"/policy/mfa_required":                                        collectortest.Absent,
					"/policy/mfa_required_coverage_pct":                           collectortest.Absent,
					"/privileged_access/privileged_users_present":                 true,
					"/privileged_access/privileged_users_count":                   2,
					"/privileged_access/privileged_mfa_coverage_pct":              collectortest.Absent,
					"/privileged_access/privileged_phishing_resistant_pct":        collectortest.Absent,
					"/privileged_access/privileged_phishing_resistant_user_count": collectortest.Absent,
					"/privileged_access/standing_privileged_users_present":        true,
					"/privileged_access/standing_privileged_users_count":          1,
					"/policy/phishing_resistant_required_for_privileged":          collectortest.Absent,
					"/lifecycle/account_count":                                    8,
					"/policy/minimum_password_length":                             collectortest.Absent,
					"/app_security/sso_coverage_pct":                              collectortest.Absent,
					"/policy/session_lifetime_max_min":                            20160,
					"/policy/legacy_auth_blocked":                                 collectortest.Absent,
				}},
			},
			{
				Name:          "token rejected",
				ExpectFailure: componentsdk.CodeAuthFailed,
				Responses: []collectortest.Response{{
					Method: http.MethodPost,
					URL:    kitTokenURL,
					Status: http.StatusBadRequest,
					Body:   `{"error":"invalid_grant","error_description":"Invalid JWT Signature."}`,
				}},
			},
			{
				// No usage report is out yet, so no privileged user's
				// passkeys are read. No policy limits the super admin's
				// 2-Step Verification methods.
				Name:      "empty tenant",
				Responses: emptyTenant().responses(),
				Expect: map[string]map[string]any{
					detailedPath: {
						"/usage_report_date":                    nil,
						"/users/total":                          nil,
						"/users/active":                         1,
						"/groups/total":                         0,
						"/vault/matters_count":                  0,
						"/device_access/access_context_manager": nil,
						"/sign_in":                              nil,
					},
					idpPosturePath: {
						"/privileged_access/privileged_phishing_resistant_pct": collectortest.Absent,
						"/privileged_access/standing_privileged_users_count":   1,
						"/policy/phishing_resistant_required_for_privileged":   false,
					},
				},
			},
			{
				// The delegated admin's role can only read, so the super
				// admin is the one privileged user. Super admins sign in
				// with Google, so the privileged MFA values are written
				// though one org unit signs in through Okta.
				Name:      "delegated admin with a read-only role",
				Responses: readOnlyAdminTenant().withCustomerKey(),
				Expect: map[string]map[string]any{
					detailedPath: {"/admins/privileged_users_count": 2, "/admins/delegated_admin_count": 1},
					idpPosturePath: {
						"/privileged_access/privileged_users_count":      1,
						"/privileged_access/privileged_mfa_coverage_pct": 100,
						"/policy/mfa_required_coverage_pct":              collectortest.Absent,
					},
				},
			},
			{
				// The delegated admin's role is assigned to a group they
				// are in, so they are privileged as in the clean tenant.
				Name:      "delegated admin with a role through a group",
				Responses: groupRoleTenant().withCustomerKey(),
				Expect: map[string]map[string]any{
					detailedPath: {"/admins/inventory/1/roles/0": "Helpdesk Lite"},
					idpPosturePath: {
						"/privileged_access/privileged_users_count":          2,
						"/privileged_access/standing_privileged_users_count": 2,
					},
				},
			},
			{
				// The iPhone counts as neither compliant nor non-compliant.
				Name:      "mobile device with no compromise status",
				Responses: noCompromiseStatusTenant().withCustomerKey(),
				Expect: map[string]map[string]any{detailedPath: {
					"/endpoint/compliant_by_os/ANDROID": 1,
					"/endpoint/compliant_by_os/IOS":     nil,
					"/endpoint/non_compliant_by_os/IOS": nil,
					"/endpoint/inventory/1/compliant":   nil,
				}},
			},
			{
				Name:      "usage report behind the Directory",
				Responses: reportLagTenant().responses(),
				Expect: map[string]map[string]any{
					detailedPath: {
						"/usage_report_date":                "2026-04-07",
						"/users/active":                     7,
						"/authentication/2sv_enrolled_pct":  100,
						"/authentication/2sv_enforced_pct":  100,
						"/authentication/2sv_protected_pct": 85.71,
						"/activity/active_7d_pct":           100,
					},
					idpPosturePath: {
						"/policy/mfa_required":              true,
						"/policy/mfa_required_coverage_pct": 100,
					},
				},
			},
			{
				Name:      "partial usage report for the newest date",
				Responses: partialReportTenant().responses(),
				Expect: map[string]map[string]any{
					detailedPath: {
						"/usage_report_date":                  "2026-04-06",
						"/authentication/security_keys_total": 2,
						"/authentication/passkey_users_pct":   12.5,
					},
					idpPosturePath: {"/user_security/mfa_phishing_resistant_pct": 12},
				},
			},
			{
				Name:      "partial usage report for every date",
				Responses: allPartialReportsTenant().responses(),
				Expect: map[string]map[string]any{detailedPath: {
					"/usage_report_date":                  nil,
					"/users/total":                        nil,
					"/authentication/security_keys_total": nil,
				}},
			},
			{
				Name:      "session controls refused for a token without the scope",
				Responses: sessionScopeDeniedTenant().withCustomerKey(),
				Expect: map[string]map[string]any{
					detailedPath:   {"/sign_in/web_session_duration_max_minutes": collectortest.Absent, "/sign_in/less_secure_apps_allowed": true},
					idpPosturePath: {"/policy/session_lifetime_max_min": collectortest.Absent, "/policy/legacy_auth_blocked": collectortest.Absent},
				},
			},
			{
				Name:      "session controls policy without a length",
				Responses: sessionWithoutLengthTenant().withCustomerKey(),
				Expect: map[string]map[string]any{
					idpPosturePath: {"/policy/session_lifetime_max_min": collectortest.Absent},
				},
			},
			{
				Name:      "less secure apps blocked everywhere",
				Responses: lessSecureAppsBlockedTenant().withCustomerKey(),
				Expect: map[string]map[string]any{
					detailedPath:   {"/sign_in/less_secure_apps_allowed": false},
					idpPosturePath: {"/policy/legacy_auth_blocked": collectortest.Absent, "/policy/session_lifetime_max_min": 20160},
				},
			},
			{
				Name:      "admin policies override Google's defaults",
				Responses: defaultsOverriddenTenant().withCustomerKey(),
				Expect: map[string]map[string]any{
					detailedPath:   {"/passwords/policy/minimum_length": 12, "/sign_in/web_session_duration_max_minutes": 720},
					idpPosturePath: {"/policy/session_lifetime_max_min": 720},
				},
			},
			{
				// The assignment's org unit holds no user, so everyone signs
				// in with Google and the MFA values are written. The super
				// admin has a passkey, and the delegated admin is not
				// enforced in 2-Step Verification.
				Name:      "SSO assignment for an org unit with no users",
				Responses: ssoEmptyOrgUnitTenant().withCustomerKey(),
				Expect: map[string]map[string]any{idpPosturePath: {
					"/policy/mfa_required":                                        false,
					"/policy/mfa_required_coverage_pct":                           33,
					"/privileged_access/privileged_mfa_coverage_pct":              100,
					"/privileged_access/privileged_phishing_resistant_user_count": 1,
					"/privileged_access/privileged_phishing_resistant_pct":        50,
					"/policy/phishing_resistant_required_for_privileged":          false,
				}},
			},
			{
				// The super admin has a security key and the delegated admin
				// nothing phishing-resistant. Eng's policy and the admins
				// group's allow each only passkeys.
				Name:      "privileged users limited to passkeys",
				Responses: passkeyAdminsTenant().withCustomerKey(),
				Expect: map[string]map[string]any{idpPosturePath: {
					"/privileged_access/privileged_phishing_resistant_user_count": 1,
					"/privileged_access/privileged_phishing_resistant_pct":        50,
					"/policy/phishing_resistant_required_for_privileged":          true,
				}},
			},
			{
				// The root's policy outranks the admins group's, so the
				// super admin may use any method but a phone.
				Name:      "admins group policy outranked by the root's",
				Responses: passkeyGroupOutrankedTenant().withCustomerKey(),
				Expect: map[string]map[string]any{idpPosturePath: {
					"/policy/phishing_resistant_required_for_privileged": false,
				}},
			},
			{
				// Two engineers, one through a nested group, sign in
				// through Okta.
				Name:      "SSO assignment for a group",
				Responses: ssoGroupTenant(`[{"id":"u3","type":"USER"},{"id":"u7","type":"USER"},{"id":"02xcytpi1n5w7xq","type":"GROUP"}]`).withCustomerKey(),
				Expect: map[string]map[string]any{idpPosturePath: {
					"/policy/mfa_required":              collectortest.Absent,
					"/policy/mfa_required_coverage_pct": collectortest.Absent,
				}},
			},
			{
				// The group holds only an outside user, so every user of
				// the tenant signs in with Google.
				Name:      "SSO assignment for a group of outside users",
				Responses: ssoGroupTenant(`[{"id":"103482650190827364511","type":"EXTERNAL"}]`).withCustomerKey(),
				Expect: map[string]map[string]any{idpPosturePath: {
					"/policy/mfa_required":              false,
					"/policy/mfa_required_coverage_pct": 33,
				}},
			},
			{
				Name:      "delegated admin cannot read the tenant record",
				Responses: delegatedAdminTenant().responses(),
				Expect: map[string]map[string]any{detailedPath: {
					"/customer_id": nil,
					"/org_domain":  nil,
					"/drive_external_sharing/external_share_events": nil,
					"/users/active":                    6,
					"/authentication/2sv_enrolled_pct": 66.67,
					"/admins/privileged_users_count":   2,
					"/passwords/policy/minimum_length": 12,
				}},
			},
		},
		Required: []string{googleworkspace.OpToken},
		Semantics: []collectortest.Semantic{
			{
				Operation: googleworkspace.OpVaultMattersList,
				Fault:     "404",
				Meaning:   "the tenant's edition does not include Vault",
				Expect: map[string]map[string]any{detailedPath: {
					"/vault/licensed":      false,
					"/vault/matters_count": nil,
					"/vault/holds_count":   nil,
				}},
			},
			{
				Operation: googleworkspace.OpPoliciesList,
				Fault:     "404",
				Meaning:   "the tenant's edition does not include the Policy API",
				Expect:    map[string]map[string]any{detailedPath: {"/passwords/policy": nil, "/sign_in": nil}},
				Positions: []string{collectortest.PositionAll},
			},
			emptyList(googleworkspace.OpSAMLProfilesList, "no SAML profile is configured", map[string]any{
				"/domain_settings/sso_configured": false, "/domain_settings/saml_profile_count": 0,
			}),
			noSSOAssignments,
			emptyList(googleworkspace.OpPoliciesList, "the Policy API returns no policy of the setting type asked for", map[string]any{
				"/passwords/policy": nil, "/sign_in": nil,
			}, collectortest.PositionAll),
			emptyList(googleworkspace.OpAccessPoliciesList, "the organization has no access policy", map[string]any{
				"/device_access/access_context_manager": nil,
			}),
			emptyList(googleworkspace.OpAccessLevelsList, "the access policy has no access levels", map[string]any{
				"/device_access/access_context_manager/basic_access_levels_count":  0,
				"/device_access/access_context_manager/custom_access_levels_count": 0,
			}),
			emptyList(googleworkspace.OpVaultMattersList, "the tenant has no Vault matters", map[string]any{
				"/vault/matters_count": 0, "/vault/holds_count": 0,
			}),
			emptyList(googleworkspace.OpVaultHoldsList, "the matter has no holds", map[string]any{
				"/vault/holds_count": 0, "/vault/matters/0/hold_count": 0,
			}),
		},
		Waivers: []collectortest.Waiver{
			{Check: collectortest.WaiveIgnore, Subject: detailedPath + " /diagnostics", Reason: "The diagnostics repeat the run's gaps in text, so a fault changes them as it should.", Expires: kitWaiverExpires},
			insensitive(googleworkspace.OpToken, kitSignIn),
			{Check: collectortest.WaiveRecording, Subject: "google-workspace", Reason: "The suite builds Google's answers by hand; no recording of the google-workspace sandbox is replayed yet.", Expires: kitWaiverExpires},
		},
		Omissions:   kitOmissions(),
		Populations: kitPopulations(),
		Operations:  kitOperations,
		Faults: []collectortest.Fault{
			collectortest.StatusFault("403-rate-limited-once", http.StatusForbidden, nil, kitRateLimited, "", true),
			collectortest.StatusFault("403-rate-limited", http.StatusForbidden, nil, kitRateLimited, componentsdk.CodeRateLimited, false),
		},
	}
}

// kitWaiverExpires is when the suite's waivers lapse and are read again.
const kitWaiverExpires = "2027-12-11"

const kitSignIn = "This call is the run's sign-in. Its answer decides only whether the run starts and which credentials later calls sign with, so no value in the artifacts changes with it."

func insensitive(op, reason string) collectortest.Waiver {
	return collectortest.Waiver{Check: collectortest.WaiveInsensitive, Subject: op, Reason: reason, Expires: kitWaiverExpires}
}

func TestCollectorKit(t *testing.T) {
	collectortest.Run(t, kitSuite())
}

// The OIDC mode's sign-in: the runner's identity token, its exchange at
// Google's Security Token Service, impersonating the service account, and a
// signed delegation assertion exchanged for each scope's token.
const (
	kitGitHubTokenURL      = "https://pipelines.actions.githubusercontent.test/abc/_apis/idtoken?api-version=2.0"
	kitRunnerRequestToken  = "kit-runner-request-token-0123456789"
	kitIdentityProvider    = "projects/123/locations/global/workloadIdentityPools/epack/providers/github"
	kitServiceAccountsPath = "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/" + kitServiceAccount
)

func oidcTokenResponses() []collectortest.Response {
	audience := "//iam.googleapis.com/" + kitIdentityProvider
	return []collectortest.Response{
		get(kitGitHubTokenURL+"&audience="+url.QueryEscape(audience), `{"value":"kit-runner-identity-token"}`),
		{Method: http.MethodPost, URL: "https://sts.googleapis.com/v1/token", Body: `{"access_token":"kit-federated-token","issued_token_type":"urn:ietf:params:oauth:token-type:access_token","token_type":"Bearer","expires_in":3600}`},
		{Method: http.MethodPost, URL: kitServiceAccountsPath + ":generateAccessToken", Body: `{"accessToken":"kit-service-account-token","expireTime":"2099-01-01T00:00:00Z"}`},
		{Method: http.MethodPost, URL: kitServiceAccountsPath + ":signJwt?alt=json&prettyPrint=false", Body: `{"keyId":"kit-key","signedJwt":"kit-signed-assertion"}`},
	}
}

func oidcSuite() collectortest.Suite {
	s := kitSuite()
	s.Name = "google-workspace-oidc"
	s.Config = map[string]any{
		"admin_email":                kitAdminEmail,
		"auth_mode":                  "oidc",
		"workload_identity_provider": kitIdentityProvider,
		"service_account":            kitServiceAccount,
		"level":                      "trust",
	}
	s.Secrets = map[string]string{"ACTIONS_ID_TOKEN_REQUEST_TOKEN": kitRunnerRequestToken}
	s.Scenarios = []collectortest.Scenario{
		{Name: "clean", Responses: append(oidcTokenResponses(), cleanTenant().withCustomerKey()...)},
		{Name: "SSO assignment for an org unit with no users", Responses: append(oidcTokenResponses(), ssoEmptyOrgUnitTenant().withCustomerKey()...), Expect: map[string]map[string]any{
			idpPosturePath: {
				"/policy/mfa_required_coverage_pct":                    33,
				"/privileged_access/privileged_phishing_resistant_pct": 50,
				"/privileged_access/standing_privileged_users_present": true,
			},
		}},
		{
			Name:          "runner identity rejected",
			ExpectFailure: componentsdk.CodeAuthFailed,
			Responses: append(oidcTokenResponses()[:1], collectortest.Response{
				Method: http.MethodPost,
				URL:    "https://sts.googleapis.com/v1/token",
				Status: http.StatusBadRequest,
				Body:   `{"error":"invalid_grant","error_description":"The given credential is rejected by the attribute condition."}`,
			}),
		},
	}
	tokenOps := []string{
		googleworkspace.OpGitHubIDToken, googleworkspace.OpSTSToken, googleworkspace.OpImpersonate,
		googleworkspace.OpSignJWT, googleworkspace.OpToken,
	}
	s.Required = tokenOps
	s.Waivers = slices.DeleteFunc(slices.Clone(s.Waivers), func(w collectortest.Waiver) bool {
		return w.Check == collectortest.WaiveInsensitive
	})
	for _, op := range tokenOps {
		s.Waivers = append(s.Waivers, insensitive(op, kitSignIn))
	}
	s.Waivers = append(s.Waivers, insensitive(googleworkspace.OpOrgUnitsList, "A trust run reads the org units only to place the users an SSO assignment covers. The clean tenant's assignment covers users, and no change to the org units can lower that count, since an org unit the collector cannot place counts as covering everyone. The scenario with an assignment on an empty org unit pins the values they give."))
	s.Operations = append(append([]string(nil), tokenOps...),
		googleworkspace.OpCustomersGet, googleworkspace.OpUsageReportGet, googleworkspace.OpUserUsageReportGet, googleworkspace.OpUsersList,
		googleworkspace.OpRolesList, googleworkspace.OpUserAssignmentsList,
		googleworkspace.OpAccessEventsList, googleworkspace.OpPoliciesList,
		googleworkspace.OpSAMLProfilesList, googleworkspace.OpSSOAssignmentsList,
		googleworkspace.OpOrgUnitsList,
	)
	// A trust run writes no domain settings, so no SAML profile shows as
	// the MFA values every user's Google sign-in gives.
	s.Semantics = slices.DeleteFunc(slices.Clone(s.Semantics), func(sem collectortest.Semantic) bool {
		return sem.Operation == googleworkspace.OpSAMLProfilesList
	})
	noProfiles := noSSOAssignments
	noProfiles.Operation, noProfiles.Meaning = googleworkspace.OpSAMLProfilesList, "no SAML profile is configured"
	s.Semantics = append(s.Semantics, noProfiles)
	s.Faults = nil
	// A trust run writes no inventory, device, Vault, Drive or OAuth values,
	// no access level values without Context-Aware Access denials, and no
	// value an expiring role assignment moves in this tenant.
	withoutDeclared(&s,
		googleworkspace.OpAccessLevelsList, googleworkspace.OpAccessPoliciesList, googleworkspace.OpChromeOSDevicesList,
		googleworkspace.OpGroupsList, googleworkspace.OpMobileDevicesList, googleworkspace.OpOrgUnitsList,
		googleworkspace.OpRolesList+" /items/*/isSystemRole", googleworkspace.OpVaultMattersList, googleworkspace.OpVaultHoldsList,
		googleworkspace.OpActivitiesList,
		googleworkspace.OpUserAssignmentsList+" /items/*/expirationDetails",
	)
	return s
}

// privilegedSignInSuite runs the kit at the trust level over a tenant where
// every user signs in with Google and policy limits both admins to passkeys.
// The clean tenant's SSO assignment covers its delegated admin, which leaves
// out the privileged phishing-resistant values and skips their reads, so the
// fault matrix and the trace map reach those reads only here.
func privilegedSignInSuite() collectortest.Suite {
	s := kitSuite()
	s.Name = "google-workspace-privileged-sign-in"
	s.Config = kitConfig()
	s.Config["level"] = "trust"
	s.Scenarios = []collectortest.Scenario{
		{
			Name:      "privileged users limited to passkeys",
			Responses: passkeyAdminsTenant().withCustomerKey(),
			Expect: map[string]map[string]any{idpPosturePath: {
				"/privileged_access/privileged_phishing_resistant_pct":        50,
				"/privileged_access/standing_privileged_users_present":        true,
				"/policy/phishing_resistant_required_for_privileged":          true,
				"/privileged_access/privileged_phishing_resistant_user_count": collectortest.Absent,
			}},
		},
		{
			Name:      "admins group policy outranked by the root's",
			Responses: passkeyGroupOutrankedTenant().withCustomerKey(),
			Expect: map[string]map[string]any{idpPosturePath: {
				"/policy/phishing_resistant_required_for_privileged": false,
			}},
		},
	}
	s.Operations = []string{
		googleworkspace.OpToken, googleworkspace.OpCustomersGet, googleworkspace.OpUsageReportGet,
		googleworkspace.OpUserUsageReportGet, googleworkspace.OpUsersList, googleworkspace.OpRolesList,
		googleworkspace.OpUserAssignmentsList, googleworkspace.OpAccessEventsList,
		googleworkspace.OpAccessPoliciesList, googleworkspace.OpAccessLevelsList, googleworkspace.OpPoliciesList,
		googleworkspace.OpSAMLProfilesList, googleworkspace.OpSSOAssignmentsList,
		googleworkspace.OpOrgUnitsList, googleworkspace.OpMembersList,
	}
	const emptyOrgUnit = "The tenant's SSO assignment is on an org unit with no users, so no change to the SAML profiles or the SSO assignments moves a value. The kit suite's clean tenant pins what they give."
	s.Waivers = append(slices.Clone(s.Waivers), insensitive(googleworkspace.OpSAMLProfilesList, emptyOrgUnit), insensitive(googleworkspace.OpSSOAssignmentsList, emptyOrgUnit))
	noSSO := collectortest.Semantic{
		Operation: googleworkspace.OpSSOAssignmentsList,
		Fault:     "empty-object",
		Meaning:   "no org unit or group signs in through a SAML profile",
		Expect:    map[string]map[string]any{idpPosturePath: {"/policy/phishing_resistant_required_for_privileged": true}},
	}
	noProfiles := noSSO
	noProfiles.Operation, noProfiles.Meaning = googleworkspace.OpSAMLProfilesList, "no SAML profile is configured"
	s.Semantics = slices.DeleteFunc(slices.Clone(s.Semantics), func(sem collectortest.Semantic) bool {
		return sem.Operation == googleworkspace.OpSAMLProfilesList || sem.Operation == googleworkspace.OpSSOAssignmentsList
	})
	s.Semantics = append(s.Semantics, noSSO, noProfiles)
	s.Faults = nil
	s.Omissions = append(slices.Clone(s.Omissions), privilegedOmissions()...)
	s.Populations = append(slices.Clone(s.Populations), privilegedPopulations()...)
	// A trust run writes no inventory, device, Vault, Drive or OAuth values,
	// its SSO assignment covers no user, its access level sets no OS or
	// screen lock rule, and no role assignment in it expires.
	withoutDeclared(&s,
		googleworkspace.OpChromeOSDevicesList, googleworkspace.OpGroupsList, googleworkspace.OpMobileDevicesList,
		googleworkspace.OpOrgUnitsList, googleworkspace.OpRolesList+" /items/*/isSystemRole", googleworkspace.OpVaultMattersList,
		googleworkspace.OpVaultHoldsList, googleworkspace.OpActivitiesList, googleworkspace.OpSAMLProfilesList,
		googleworkspace.OpSSOAssignmentsList,
		googleworkspace.OpUserAssignmentsList+" /items/*/expirationDetails",
		googleworkspace.OpAccessLevelsList+" /accessLevels/*/basic/conditions/*/devicePolicy/osConstraints",
		googleworkspace.OpAccessLevelsList+" /accessLevels/*/basic/conditions/*/devicePolicy/requireScreenlock",
	)
	return s
}

func TestCollectorKitPrivilegedSignIn(t *testing.T) {
	collectortest.Run(t, privilegedSignInSuite())
}

func TestCollectorKitOIDC(t *testing.T) {
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_URL", kitGitHubTokenURL)
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", kitRunnerRequestToken)
	collectortest.Run(t, oidcSuite())
}

func TestRejectedKeyFailsTheRunWithAuthFailed(t *testing.T) {
	replay, err := collectortest.NewReplay(collectortest.Scenario{
		Name: "token rejected",
		Responses: []collectortest.Response{{
			Method: http.MethodPost,
			URL:    kitTokenURL,
			Status: http.StatusBadRequest,
			Body:   `{"error":"invalid_grant","error_description":"Invalid JWT Signature."}`,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	res := componentsdk.RunInProcess(Spec("test", "collectortest"), Run, componentsdk.InProcessOptions{
		Config:    kitConfig(),
		Secrets:   kitSecrets(),
		Transport: replay,
	})
	if res.ExitCode != 3 || res.Failure == nil || res.Failure.Code != componentsdk.CodeAuthFailed {
		t.Fatalf("exit %d, failure %+v; want exit 3 with auth_failed", res.ExitCode, res.Failure)
	}
	if len(res.Artifacts) != 0 {
		t.Fatalf("a failed sign-in emitted %d artifacts, want none", len(res.Artifacts))
	}
	if unmatched := replay.Unmatched(); len(unmatched) > 0 {
		t.Fatalf("a failed sign-in went on to call %v", unmatched)
	}
}

// accountIDTenant is the clean tenant where the Cloud organization holds two
// access policies, the device-policy level has no title, and the session
// controls read fails with a message naming the customer, the organization,
// and an access policy.
func accountIDTenant() kitTenant {
	t := cleanTenant()
	t.accessPolicies = `{"accessPolicies":[
		{"name":"accessPolicies/111","parent":"organizations/` + kitOrganizationID + `","title":"Corp policy"},
		{"name":"accessPolicies/222","parent":"organizations/` + kitOrganizationID + `","title":"Lab policy"}
	]}`
	t.accessLevels = `{"accessLevels":[{"name":"accessPolicies/111/accessLevels/untitled_device","basic":{"conditions":[{"devicePolicy":{"requireScreenlock":true}}]}}]}`
	t.sessionStatus = http.StatusBadRequest
	t.sessionPolicies = `{"error":{"code":400,"message":"customers/` + kitCustomerID + ` in organizations/` + kitOrganizationID + ` cannot read accessPolicies/111.","errors":[{"message":"bad request","domain":"global","reason":"badRequest"}],"status":"INVALID_ARGUMENT"}}`
	return t
}

// A trust run writes no customer ID, Cloud organization ID, or access policy
// name: not in the artifacts, their diagnostics, or the collector result. An
// audit run writes them as before.
func TestTrustRunWritesNoAccountIDs(t *testing.T) {
	run := func(level componentsdk.Level) (componentsdk.InProcessResult, OrgPosture) {
		t.Helper()
		config := kitConfig()
		config["level"] = string(level)
		replay, err := collectortest.NewReplay(collectortest.Scenario{Name: t.Name(), Responses: accountIDTenant().responses()})
		if err != nil {
			t.Fatal(err)
		}
		res := componentsdk.RunInProcess(Spec("test", "collectortest"), Run, componentsdk.InProcessOptions{
			Config:    config,
			Secrets:   kitSecrets(),
			Transport: replay,
			Clock:     func() time.Time { return kitNow },
		})
		if res.ExitCode != 0 || res.Result == nil {
			t.Fatalf("run failed with exit %d: %s", res.ExitCode, res.Stderr)
		}
		var posture OrgPosture
		for _, artifact := range res.Artifacts {
			if artifact.Path == detailedPath {
				if err := json.Unmarshal(artifact.Data, &posture); err != nil {
					t.Fatal(err)
				}
			}
		}
		return res, posture
	}
	warned := func(posture OrgPosture, want string) bool {
		return posture.Diagnostics != nil && slices.Contains(posture.Diagnostics.Warnings, want)
	}

	trust, posture := run(componentsdk.LevelTrust)
	for _, artifact := range trust.Artifacts {
		for _, id := range []string{kitCustomerID, kitOrganizationID, "accessPolicies/"} {
			if strings.Contains(string(artifact.Data), id) {
				t.Errorf("%s names %s at trust: %s", artifact.Path, id, artifact.Data)
			}
		}
	}
	if acm := posture.DeviceAccess.AccessContextManager; !slices.Equal(acm.BasicDevicePolicyAccessLevelTitles, []string{"untitled_device"}) {
		t.Errorf("titles = %q at trust, want the untitled level by its own name", acm.BasicDevicePolicyAccessLevelTitles)
	}
	for _, want := range []string{
		"multiple access context manager policies found for the configured organization; using the first by name",
		"surface session_controls: scan failed: invalid_response",
	} {
		if !warned(posture, want) {
			t.Errorf("warnings = %q at trust, want %q", posture.Diagnostics.Warnings, want)
		}
	}
	for _, check := range trust.Result.Checks {
		t.Errorf("trust run has check finding %+v", check)
	}

	_, posture = run(componentsdk.LevelAudit)
	if got := posture.CustomerID.Value; got == nil || *got != kitCustomerID {
		t.Errorf("customer_id = %v at audit, want %s", got, kitCustomerID)
	}
	acm := posture.DeviceAccess.AccessContextManager
	if acm.AccessPolicyName != "accessPolicies/111" || acm.AccessPolicyParent != "organizations/"+kitOrganizationID {
		t.Errorf("access policy = %q in %q at audit, want accessPolicies/111 in organizations/%s", acm.AccessPolicyName, acm.AccessPolicyParent, kitOrganizationID)
	}
	if !slices.Equal(acm.BasicDevicePolicyAccessLevelTitles, []string{"accessPolicies/111/accessLevels/untitled_device"}) {
		t.Errorf("titles = %q at audit, want the untitled level by its resource name", acm.BasicDevicePolicyAccessLevelTitles)
	}
	if want := "multiple access context manager policies found for organizations/" + kitOrganizationID + "; using accessPolicies/111"; !warned(posture, want) {
		t.Errorf("warnings = %q at audit, want %q", posture.Diagnostics.Warnings, want)
	}
	if !slices.ContainsFunc(posture.Diagnostics.Warnings, func(w string) bool {
		return strings.HasPrefix(w, "surface session_controls: scan failed: ") && strings.Contains(w, "customers/"+kitCustomerID)
	}) {
		t.Errorf("warnings = %q at audit, want Google's message on the session controls read", posture.Diagnostics.Warnings)
	}
}
