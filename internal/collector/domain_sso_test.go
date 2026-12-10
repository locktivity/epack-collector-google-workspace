package collector

import (
	"errors"
	"strings"
	"testing"

	"github.com/locktivity/epack-collector-google-workspace/internal/googleworkspace"
	"github.com/locktivity/epack/componentsdk"
)

func TestNearestMode(t *testing.T) {
	modes := map[string]string{"/": "SAML_SSO", "/Eng/Contractors": "SSO_OFF", "/Sales": "DOMAIN_WIDE_SAML_IF_ENABLED"}
	for path, want := range map[string]string{
		"/":                     "SAML_SSO",
		"/Eng":                  "SAML_SSO",
		"/Eng/Contractors":      "SSO_OFF",
		"/Eng/Contractors/Temp": "SSO_OFF",
		"/Sales/West":           "DOMAIN_WIDE_SAML_IF_ENABLED",
	} {
		if got := nearestMode(modes, path); got != want {
			t.Errorf("nearestMode(%q) = %q, want %q", path, got, want)
		}
	}
	if got := nearestMode(map[string]string{"/Eng": "SAML_SSO"}, "/Sales"); got != "SSO_OFF" {
		t.Errorf("nearestMode with no assignment above = %q, want SSO_OFF", got)
	}
}

func TestOrgUnitModesPlacesTheRootAndDirectoryIDs(t *testing.T) {
	units := []googleworkspace.OrgUnit{
		{ID: "id:03ph8a2z1", ParentID: "id:03ph8a2z0", Path: "/Eng", ParentPath: "/"},
		{ID: "id:03ph8a2z3", ParentID: "id:03ph8a2z1", Path: "/Eng/Contractors", ParentPath: "/Eng"},
	}
	got, everyone := orgUnitModes(units, map[string]string{"orgUnits/03ph8a2z0": "SAML_SSO", "orgUnits/03ph8a2z3": "SSO_OFF"})
	if everyone || got["/"] != "SAML_SSO" || got["/Eng/Contractors"] != "SSO_OFF" || len(got) != 2 {
		t.Fatalf("orgUnitModes = %v, %v", got, everyone)
	}
	if _, everyone := orgUnitModes(units, map[string]string{"orgUnits/03ph8a2z9": "SAML_SSO"}); !everyone {
		t.Error("an SSO assignment on an org unit the list lacks should cover everyone")
	}
	if got, everyone := orgUnitModes(units, map[string]string{"orgUnits/03ph8a2z9": "SSO_OFF"}); everyone || len(got) != 0 {
		t.Errorf("an SSO_OFF assignment on an org unit the list lacks = %v, %v, want it ignored", got, everyone)
	}
}

// ssoUnits is a root org unit with Eng under it and Contractors under Eng.
var ssoUnits = []googleworkspace.OrgUnit{
	{ID: "id:03ph8a2z1", ParentID: "id:03ph8a2z0", Path: "/Eng", ParentPath: "/"},
	{ID: "id:03ph8a2z3", ParentID: "id:03ph8a2z1", Path: "/Eng/Contractors", ParentPath: "/Eng"},
}

func ssoClient(assignments ...googleworkspace.SSOAssignment) *mockClient {
	return &mockClient{
		users: []googleworkspace.User{
			{ID: "u1", PrimaryEmail: "admin@example.com", IsAdmin: true, IsEnrolledIn2Sv: true, OrgUnitPath: "/"},
			{ID: "u2", PrimaryEmail: "temp@example.com", OrgUnitPath: "/Eng/Contractors"},
			{ID: "u3", PrimaryEmail: "gone@example.com", Suspended: true, OrgUnitPath: "/Eng"},
		},
		orgUnits:       ssoUnits,
		samlProfiles:   []googleworkspace.SAMLProfile{{Name: "inboundSamlSsoProfiles/abc", DisplayName: "Okta", IdpEntityID: "https://idp.example.com"}},
		ssoAssignments: assignments,
	}
}

func saml(target string) googleworkspace.SSOAssignment {
	a := googleworkspace.SSOAssignment{SSOMode: "SAML_SSO", Profile: "inboundSamlSsoProfiles/abc"}
	if strings.HasPrefix(target, "groups/") {
		a.TargetGroup = target
	} else {
		a.TargetOrgUnit = target
	}
	return a
}

func thirdPartySSO(t *testing.T, client *mockClient, level componentsdk.Level) *missing {
	t.Helper()
	c := NewWithClient(Config{AdminEmail: "admin@example.com", Recorder: &componentsdk.Recorder{}}, client)
	posture, err := c.Collect(t.Context(), level)
	if err != nil {
		t.Fatal(err)
	}
	return posture.thirdPartySSO
}

func TestSSOCoverage(t *testing.T) {
	cases := []struct {
		name        string
		client      *mockClient
		wantCovered string
	}{
		{
			name:   "SSO turned off below the assignment",
			client: ssoClient(saml("orgUnits/03ph8a2z1"), googleworkspace.SSOAssignment{SSOMode: "SSO_OFF", TargetOrgUnit: "orgUnits/03ph8a2z3"}),
		},
		{
			name:        "the root org unit",
			client:      ssoClient(saml("orgUnits/03ph8a2z0")),
			wantCovered: "2 active users",
		},
		{
			name:        "an org unit under the assignment's",
			client:      ssoClient(saml("orgUnits/03ph8a2z1")),
			wantCovered: "1 active user ",
		},
		{
			name:        "an org unit the list lacks",
			client:      ssoClient(saml("orgUnits/03ph8a2z9")),
			wantCovered: "2 active users",
		},
		{
			name: "a mode the collector does not know beside a SAML assignment",
			client: func() *mockClient {
				m := ssoClient(saml("groups/01x0gk373mzsdfg"), googleworkspace.SSOAssignment{SSOMode: "SSO_MODE_UNSPECIFIED", TargetOrgUnit: "orgUnits/03ph8a2z3"})
				m.groupUsers = map[string][]googleworkspace.GroupUser{"01x0gk373mzsdfg": {{ID: "u3", Type: "USER"}}}
				return m
			}(),
			wantCovered: "1 active user ",
		},
		{
			name: "a group with the whole customer in it",
			client: func() *mockClient {
				m := ssoClient(saml("groups/01x0gk373mzsdfg"))
				m.groupUsers = map[string][]googleworkspace.GroupUser{"01x0gk373mzsdfg": {{ID: "C123", Type: "CUSTOMER"}}}
				return m
			}(),
			wantCovered: "2 active users",
		},
		{
			name: "a group with a suspended member",
			client: func() *mockClient {
				m := ssoClient(saml("groups/01x0gk373mzsdfg"))
				m.groupUsers = map[string][]googleworkspace.GroupUser{"01x0gk373mzsdfg": {{ID: "u3", Type: "USER"}}}
				return m
			}(),
		},
		{
			name: "a group with an active member",
			client: func() *mockClient {
				m := ssoClient(saml("groups/01x0gk373mzsdfg"))
				m.groupUsers = map[string][]googleworkspace.GroupUser{"01x0gk373mzsdfg": {{ID: "u2", Type: "USER"}}}
				return m
			}(),
			wantCovered: "1 active user ",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, level := range []componentsdk.Level{componentsdk.LevelTrust, componentsdk.LevelAudit} {
				why := thirdPartySSO(t, tc.client, level)
				switch {
				case tc.wantCovered == "" && why != nil:
					t.Errorf("%s: MFA values left out: %+v", level, why)
				case tc.wantCovered != "" && (why == nil || why.code != componentsdk.CodeUnsupported || !strings.Contains(why.detail, "send "+tc.wantCovered)):
					t.Errorf("%s: thirdPartySSO = %+v, want unsupported naming %q", level, why, tc.wantCovered)
				}
			}
		})
	}
}

func TestSSOCoverageUnreadLeavesTheMFAValuesOut(t *testing.T) {
	refused := errors.New("refused")
	cases := map[string]*mockClient{
		"org units": func() *mockClient {
			m := ssoClient(saml("orgUnits/03ph8a2z1"))
			m.orgUnitsErr = refused
			return m
		}(),
		"group members": func() *mockClient {
			m := ssoClient(saml("groups/01x0gk373mzsdfg"))
			m.groupUsersErr = refused
			return m
		}(),
		"users": func() *mockClient {
			m := ssoClient(saml("orgUnits/03ph8a2z1"))
			m.usersErr = errors.New("users refused")
			return m
		}(),
	}
	for name, client := range cases {
		t.Run(name, func(t *testing.T) {
			why := thirdPartySSO(t, client, componentsdk.LevelTrust)
			if why == nil || why.err == nil {
				t.Fatalf("thirdPartySSO = %+v, want the read's error", why)
			}
		})
	}
}
