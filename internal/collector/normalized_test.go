package collector

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/locktivity/epack-collector-google-workspace/internal/googleworkspace"
	"github.com/locktivity/epack/componentsdk"
)

func postureWithCounts(level componentsdk.Level) *OrgPosture {
	return &OrgPosture{
		CollectedAtLevel: string(level),
		OrgDomain:        strPtr("example.com"),
		Users:            UserMetrics{Total: intPtr(3000), Suspended: intPtr(1), Archived: intPtr(0), Active: intPtr(2999)},
		Admins:           AdminMetrics{PrivilegedUsersCount: intPtr(3), SuperAdminCount: intPtr(1)},
		Passwords: PasswordMetrics{Policy: &PasswordPolicyConfig{
			MinimumLength: 12, AllowedStrength: strengthStrong, EnforceRequirementsAtLogin: true,
		}},
		counts: postureCounts{
			inactiveUsers: intPtr(1), enforced2SVUsers: intPtr(2998), privileged: intPtr(3), privileged2SVEnrolled: intPtr(3),
			enrolled2SVUsers: intPtr(2998), passkeyUsers: intPtr(0), lockedUsers: intPtr(1),
			weakPasswordUsers: intPtr(0), shortPasswordUsers: intPtr(0),
		},
	}
}

// Each percentage is rounded down where more is better and up where more is
// worse. A shortfall then never shows as 100, and an exposure never shows as
// 0.
func TestToIDPPostureRoundsPercentagesToWholeNumbers(t *testing.T) {
	idp := postureWithCounts(componentsdk.LevelTrust).ToIDPPosture()

	wantPercentage(t, "MFACoveragePct", idp.UserSecurity.MFACoveragePct, 99)
	wantPercentage(t, "MFARequiredCoveragePct", idp.Policy.MFARequiredCoveragePct, 99)
	wantPercentage(t, "InactivePct", idp.UserSecurity.InactivePct, 1)
	wantPercentage(t, "LockedOutPct", idp.UserSecurity.LockedOutPct, 1)
	wantPercentage(t, "SuspendedPct", idp.Lifecycle.SuspendedPct, 1)
	wantPercentage(t, "ArchivedPct", idp.Lifecycle.ArchivedPct, 0)
	if idp.Policy.MFARequired == nil || *idp.Policy.MFARequired {
		t.Fatalf("MFARequired = %s, want false with one active user not enforced", showPtr(idp.Policy.MFARequired))
	}
}

func TestToIDPPostureWritesCountsFromTheAuditLevel(t *testing.T) {
	trust := postureWithCounts(componentsdk.LevelTrust).ToIDPPosture()
	if trust.UserSecurity.UserCount != nil || trust.PrivilegedAccess.PrivilegedUsersCount != nil || trust.Lifecycle.AccountCount != nil {
		t.Fatalf("trust posture has counts: %+v %+v %+v", trust.UserSecurity, trust.PrivilegedAccess, trust.Lifecycle)
	}
	for name, flag := range map[string]*bool{
		"UsersPresent":           trust.UserSecurity.UsersPresent,
		"PrivilegedUsersPresent": trust.PrivilegedAccess.PrivilegedUsersPresent,
		"AccountsPresent":        trust.Lifecycle.AccountsPresent,
	} {
		if flag == nil || !*flag {
			t.Errorf("trust %s = %s, want true", name, showPtr(flag))
		}
	}

	audit := postureWithCounts(componentsdk.LevelAudit).ToIDPPosture()
	wantInt(t, "UserCount", audit.UserSecurity.UserCount, 2999)
	wantInt(t, "InactiveUserCount", audit.UserSecurity.InactiveUserCount, 1)
	wantInt(t, "MFARequiredUserCount", audit.Policy.MFARequiredUserCount, 2998)
	wantInt(t, "PrivilegedMFAUserCount", audit.PrivilegedAccess.PrivilegedMFAUserCount, 3)
	wantInt(t, "AccountCount", audit.Lifecycle.AccountCount, 3000)
	wantInt(t, "SuspendedAccountCount", audit.Lifecycle.SuspendedAccountCount, 1)
	wantInt(t, "MFAUserCount", audit.UserSecurity.MFAUserCount, 2998)
	wantInt(t, "PhishingResistantUserCount", audit.UserSecurity.PhishingResistantUserCount, 0)
	wantInt(t, "WeakPasswordUserCount", audit.UserSecurity.WeakPasswordUserCount, 0)
	wantInt(t, "PasswordPolicyNoncompliantUserCount", audit.UserSecurity.PasswordPolicyNoncompliantUserCount, 0)
	if audit.UserSecurity.LockedOutUserCount != nil {
		t.Errorf("LockedOutUserCount = %d, want it left out: the report's locked user may be the suspended one", *audit.UserSecurity.LockedOutUserCount)
	}
	if trust.UserSecurity.MFAUserCount != nil || trust.UserSecurity.WeakPasswordUserCount != nil {
		t.Errorf("trust user security has counts: %+v", trust.UserSecurity)
	}
}

// With no active users, every count of them is 0, whatever the usage report
// counts among suspended and archived accounts.
func TestToIDPPostureCountsNoActiveUsersAsZero(t *testing.T) {
	posture := postureWithCounts(componentsdk.LevelAudit)
	posture.Users.Active = intPtr(0)
	posture.counts.enrolled2SVUsers, posture.counts.lockedUsers = intPtr(0), intPtr(1)
	us := posture.ToIDPPosture().UserSecurity
	wantInt(t, "MFAUserCount", us.MFAUserCount, 0)
	wantInt(t, "LockedOutUserCount", us.LockedOutUserCount, 0)
}

// When the report's passkey users give the larger MFA share, they are
// counted among all accounts, so the MFA count is left out with a gap.
func TestToIDPPostureLeavesOutTheMFACountOfPasskeyUsers(t *testing.T) {
	posture := postureWithCounts(componentsdk.LevelAudit)
	posture.counts.enrolled2SVUsers, posture.counts.passkeyUsers = intPtr(10), intPtr(1500)
	us := posture.ToIDPPosture().UserSecurity
	wantPercentage(t, "MFACoveragePct", us.MFACoveragePct, 50)
	if us.MFAUserCount != nil {
		t.Fatalf("MFAUserCount = %d, want it left out", *us.MFAUserCount)
	}
	if count, fromReport := posture.mfaUserCount(); count != nil || !fromReport {
		t.Fatalf("mfaUserCount() = %v, %v, want nil, true", count, fromReport)
	}
}

// For a tenant with no privileged users, the privileged percentage is null.
// A percentage the collector could not read is left out.
func TestToIDPPostureWritesNullOverNoPrivilegedUsers(t *testing.T) {
	posture := postureWithCounts(componentsdk.LevelTrust)
	posture.Admins.PrivilegedUsersCount = intPtr(0)
	posture.counts.privileged, posture.counts.privileged2SVEnrolled = intPtr(0), intPtr(0)

	raw, err := json.Marshal(posture.ToIDPPosture().PrivilegedAccess)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"privileged_users_present":false`, `"privileged_mfa_coverage_pct":null`} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("privileged access = %s, want it to contain %s", raw, want)
		}
	}
}

// The standing values are written as countStanding counts them, the count
// from the audit level. When some admins' assignments were not read, the
// count is left out with a partial gap, and the present flag is too unless
// a known admin has standing access. A tenant with no admins has no
// standing admins either.
func TestToIDPPostureStandingAdminValues(t *testing.T) {
	const (
		present = "/privileged_access/standing_privileged_users_present"
		count   = "/privileged_access/standing_privileged_users_count"
	)
	unreadErr := componentsdk.CodeError(componentsdk.CodePermissionDenied, errors.New("listing a user's role assignments"))
	cases := []struct {
		name        string
		standing    *int
		present     *bool
		unread      int
		wantPresent *bool
		wantGaps    []string
	}{
		{name: "known", standing: intPtr(2), present: boolPtr(true), wantPresent: boolPtr(true)},
		{name: "no admins", standing: intPtr(0), present: boolPtr(false), wantPresent: boolPtr(false)},
		{name: "unread, one known standing", present: boolPtr(true), unread: 1, wantPresent: boolPtr(true), wantGaps: []string{count}},
		{name: "unread, none known standing", unread: 2, wantGaps: []string{count, present}},
	}
	for _, level := range []componentsdk.Level{componentsdk.LevelTrust, componentsdk.LevelAudit} {
		for _, tc := range cases {
			posture := postureWithCounts(level)
			posture.counts.standing, posture.counts.standingPresent = tc.standing, tc.present
			if tc.unread > 0 {
				posture.counts.standingWhy, posture.counts.standingUnread = failed(unreadErr), tc.unread
			}
			rec := &componentsdk.Recorder{}
			c := NewWithClient(Config{AdminEmail: "admin@example.com", Recorder: rec}, &mockClient{})
			pa := posture.ToIDPPosture().PrivilegedAccess
			c.recordIDPPostureGaps(posture, level)
			if showPtr(pa.StandingPrivilegedUsersPresent) != showPtr(tc.wantPresent) {
				t.Errorf("%s, %s: present = %s, want %s", level, tc.name, showPtr(pa.StandingPrivilegedUsersPresent), showPtr(tc.wantPresent))
			}
			wantCount := tc.standing
			if level != componentsdk.LevelAudit {
				wantCount = nil
			}
			if showPtr(pa.StandingPrivilegedUsersCount) != showPtr(wantCount) {
				t.Errorf("%s, %s: count = %s, want %s", level, tc.name, showPtr(pa.StandingPrivilegedUsersCount), showPtr(wantCount))
			}
			gaps := map[string]componentsdk.Gap{}
			for _, g := range rec.Gaps() {
				if g.Path == idpPosturePath {
					gaps[g.Pointer] = g
				}
			}
			for _, pointer := range []string{present, count} {
				g, ok := gaps[pointer]
				want := slices.Contains(tc.wantGaps, pointer) && (pointer == present || level == componentsdk.LevelAudit)
				switch {
				case ok != want:
					t.Errorf("%s, %s: gap at %s = %t, want %t", level, tc.name, pointer, ok, want)
				case ok && (g.Code != componentsdk.CodePermissionDenied || g.Unmeasured != tc.unread):
					t.Errorf("%s, %s: gap at %s = %s over %d unmeasured, want permission_denied over %d", level, tc.name, pointer, g.Code, g.Unmeasured, tc.unread)
				}
			}
		}
	}
}

// The usage report percentages are over the report's users, and
// users_present comes from the live scan. When the scan fails, those
// percentages are left out.
func TestToIDPPostureLeavesOutReportPercentagesWithoutTheScan(t *testing.T) {
	posture := postureWithCounts(componentsdk.LevelTrust)
	posture.Users.Active = nil
	posture.counts.inactiveUsers = nil

	us := posture.ToIDPPosture().UserSecurity
	if us != nil {
		t.Fatalf("user security = %+v, want it left out", us)
	}
}

// The password policy stays in the detailed artifact. The idp-posture schema
// has no password policy fields.
func TestToIDPPostureLeavesOutThePasswordPolicy(t *testing.T) {
	raw, err := json.Marshal(postureWithCounts(componentsdk.LevelAudit).ToIDPPosture())
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"minimum_password_length", "password_strength_required", "password_policy_enforced_for_existing_users"} {
		if strings.Contains(string(raw), key) {
			t.Fatalf("normalized posture = %s, want no %q", raw, key)
		}
	}
}

func TestArtifactPathsAreTheSDKPaths(t *testing.T) {
	if want := componentsdk.ArtifactPath(collectorName, ""); detailedPath != want {
		t.Errorf("detailedPath = %q, want %q", detailedPath, want)
	}
	if want := componentsdk.ArtifactPath(collectorName, idpSchema); idpPosturePath != want {
		t.Errorf("idpPosturePath = %q, want %q", idpPosturePath, want)
	}
}

// A delegated admin's role makes them privileged only with a privilege that
// can change users, groups, org units, security, or settings.
func TestWritePrivilege(t *testing.T) {
	for name, want := range map[string]bool{
		"SUPER_ADMIN":                  true,
		"USERS_ALL":                    true,
		"USERS_UPDATE":                 true,
		"USERS_RESET_PASSWORD":         true,
		"GROUPS_ALL":                   true,
		"CHANGE_USER_GROUP_MEMBERSHIP": true,
		"ORGANIZATION_UNITS_UPDATE":    true,
		"USER_SECURITY_ALL":            true,
		"MANAGE_USER_SETTINGS":         true,
		"USERS_RETRIEVE":               false,
		"GROUPS_RETRIEVE":              false,
		"ORGANIZATION_UNITS_RETRIEVE":  false,
		"REPORTS_ACCESS":               false,
	} {
		if got := writePrivilege(name); got != want {
			t.Errorf("writePrivilege(%s) = %v, want %v", name, got, want)
		}
	}
}

// A super admin is privileged. A delegated admin is privileged when a role
// assigned to them holds a write privilege. Without the role assignments,
// whether a delegated admin is privileged is unknown.
func TestCountPrivileged(t *testing.T) {
	admins := []adminUser{
		{id: "super", super: true, enrolled: true},
		{id: "editor", enrolled: true},
		{id: "reader"},
	}
	roles := adminRoles{
		byID: map[string]googleworkspace.Role{
			"edit": {ID: "edit", Privileges: []string{"USERS_RETRIEVE", "GROUPS_ALL"}},
			"read": {ID: "read", Privileges: []string{"USERS_RETRIEVE", "GROUPS_RETRIEVE"}},
		},
		assignments: map[string][]googleworkspace.RoleAssignment{
			"editor": {{RoleID: "edit"}},
			"reader": {{RoleID: "read"}},
		},
	}
	privileged, enrolled, unread := countPrivileged(admins, roles)
	if privileged == nil || *privileged != 2 || enrolled == nil || *enrolled != 2 || unread != 0 {
		t.Errorf("countPrivileged = %s, %s, %d; want 2, 2, 0", showPtr(privileged), showPtr(enrolled), unread)
	}
	privileged, enrolled, unread = countPrivileged(admins, adminRoles{assignmentsErr: errors.New("refused")})
	if privileged != nil || enrolled != nil || unread != 2 {
		t.Errorf("without assignments: countPrivileged = %s, %s, %d; want nil, nil, 2", showPtr(privileged), showPtr(enrolled), unread)
	}
	privileged, _, _ = countPrivileged(admins[:1], adminRoles{})
	if privileged == nil || *privileged != 1 {
		t.Errorf("super admin alone: countPrivileged = %s, want 1", showPtr(privileged))
	}
	roles.unread = map[string]error{"reader": errors.New("refused")}
	privileged, enrolled, unread = countPrivileged(admins, roles)
	if privileged != nil || enrolled != nil || unread != 1 {
		t.Errorf("reader's assignments unread: countPrivileged = %s, %s, %d; want nil, nil, 1", showPtr(privileged), showPtr(enrolled), unread)
	}
}

// The identity providers named are those a SAML_SSO assignment sends users
// to, by the profile's display name and entity ID, and the domain-wide
// profile. An assignment with SSO off names none.
func TestSAMLProviders(t *testing.T) {
	profiles := []googleworkspace.SAMLProfile{{Name: "inboundSamlSsoProfiles/abc", DisplayName: "Okta", IdpEntityID: "https://idp.example.com/entity"}}
	got := samlProviders(profiles, []googleworkspace.SSOAssignment{
		{SSOMode: "SSO_OFF", TargetOrgUnit: "orgUnits/root"},
		{SSOMode: "SAML_SSO", Profile: "inboundSamlSsoProfiles/abc", TargetOrgUnit: "orgUnits/1"},
		{SSOMode: "SAML_SSO", Profile: "inboundSamlSsoProfiles/abc", TargetGroup: "groups/2"},
		{SSOMode: "DOMAIN_WIDE_SAML_IF_ENABLED", TargetOrgUnit: "orgUnits/3"},
	})
	want := []string{"Okta (https://idp.example.com/entity)", "the domain-wide SSO profile"}
	if !slices.Equal(got, want) {
		t.Errorf("samlProviders = %q, want %q", got, want)
	}
	if got := samlProviders(profiles, []googleworkspace.SSOAssignment{{SSOMode: "SSO_OFF"}}); len(got) != 0 {
		t.Errorf("samlProviders with SSO off = %q, want none", got)
	}
}

// A delegated admin is privileged when a role assigned to a group they are
// in can change users. When their own assignments can't be read, whether they
// are privileged is unknown, and their row leaves its roles out.
func TestDelegatedAdminWithARoleThroughAGroup(t *testing.T) {
	users := []googleworkspace.User{
		{ID: "u1", PrimaryEmail: "admin@example.com", IsAdmin: true, IsEnrolledIn2Sv: true},
		{ID: "u2", PrimaryEmail: "helpdesk@example.com", IsDelegatedAdmin: true, IsEnrolledIn2Sv: true},
	}
	roles := []googleworkspace.Role{{ID: "2", Name: "Helpdesk", Privileges: []string{"USERS_UPDATE"}}}
	toGroup := []googleworkspace.RoleAssignment{{AssignedTo: "g1", RoleID: "2", ScopeType: "CUSTOMER"}}
	collect := func(client *mockClient) (*Collector, *OrgPosture, *componentsdk.Recorder) {
		t.Helper()
		rec := &componentsdk.Recorder{}
		c := NewWithClient(Config{AdminEmail: "admin@example.com", Recorder: rec}, client)
		posture, err := c.Collect(t.Context(), componentsdk.LevelAudit)
		if err != nil {
			t.Fatal(err)
		}
		posture.OrgDomain = strPtr("example.com")
		return c, posture, rec
	}

	_, posture, _ := collect(&mockClient{users: users, roles: roles, roleAssignments: toGroup, userRoleAssignments: map[string][]googleworkspace.RoleAssignment{"u2": toGroup}})
	wantInt(t, "PrivilegedUsersCount", posture.ToIDPPosture().PrivilegedAccess.PrivilegedUsersCount, 2)
	if got := posture.Admins.Inventory[1].Roles; !slices.Equal(got, []string{"Helpdesk"}) {
		t.Errorf("helpdesk roles = %q, want Helpdesk", got)
	}

	c, posture, rec := collect(&mockClient{users: users, roles: roles, roleAssignments: toGroup, userRoleAssignmentsErr: errors.New("refused")})
	pa := posture.ToIDPPosture().PrivilegedAccess
	c.recordIDPPostureGaps(posture, componentsdk.LevelAudit)
	if pa.PrivilegedUsersCount != nil {
		t.Errorf("PrivilegedUsersCount = %d, want it left out", *pa.PrivilegedUsersCount)
	}
	var partial bool
	for _, g := range rec.Gaps() {
		if g.Path == idpPosturePath && g.Pointer == "/privileged_access/privileged_users_count" {
			partial = g.Status == componentsdk.GapPartial && g.Unmeasured == 1
		}
	}
	if !partial {
		t.Errorf("no partial gap with 1 unmeasured at privileged_users_count; gaps = %+v", rec.Gaps())
	}
	if posture.Admins.Inventory[1].Roles != nil || !hasGap(rec, "/admins/inventory/1/roles") {
		t.Errorf("helpdesk roles = %q, want them left out with a gap", posture.Admins.Inventory[1].Roles)
	}
}

// When the roles can't be read and no delegated admin needs them, the
// privileged values are written from the super admins, with no gap.
func TestRolesUnreadWithoutDelegatedAdmins(t *testing.T) {
	client := &mockClient{
		users:    []googleworkspace.User{{ID: "u1", PrimaryEmail: "admin@example.com", IsAdmin: true, IsEnrolledIn2Sv: true}},
		rolesErr: errors.New("refused"),
	}
	rec := &componentsdk.Recorder{}
	c := NewWithClient(Config{AdminEmail: "admin@example.com", Recorder: rec}, client)
	posture, err := c.Collect(t.Context(), componentsdk.LevelAudit)
	if err != nil {
		t.Fatal(err)
	}
	posture.OrgDomain = strPtr("example.com")
	pa := posture.ToIDPPosture().PrivilegedAccess
	c.recordIDPPostureGaps(posture, componentsdk.LevelAudit)
	wantInt(t, "PrivilegedUsersCount", pa.PrivilegedUsersCount, 1)
	for _, g := range rec.Gaps() {
		if g.Path == idpPosturePath && (strings.HasPrefix(g.Pointer, "/privileged_access/privileged_users") || strings.HasPrefix(g.Pointer, "/privileged_access/privileged_mfa")) {
			t.Errorf("gap %+v on a privileged value that is written", g)
		}
	}
}

// Context-Aware Access logs record only denials, so with no denial that
// cites device state the value is left out with a gap, never written false.
func TestManagedDeviceRequiredGapWithoutDeviceDenials(t *testing.T) {
	cases := map[string]struct {
		events  []googleworkspace.ContextAwareAccessEvent
		wantGap bool
	}{
		"no denials":               {wantGap: true},
		"a denial with no device":  {events: []googleworkspace.ContextAwareAccessEvent{{UserEmail: "bob@example.com", Application: "Drive"}}, wantGap: true},
		"a denial on device state": {events: []googleworkspace.ContextAwareAccessEvent{{UserEmail: "bob@example.com", Application: "Gmail", DeviceState: "Unmanaged"}}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			client := &mockClient{
				users:                    []googleworkspace.User{{ID: "u1", PrimaryEmail: "admin@example.com", IsAdmin: true, IsEnrolledIn2Sv: true}},
				contextAwareAccessEvents: tc.events,
			}
			rec := &componentsdk.Recorder{}
			c := NewWithClient(Config{AdminEmail: "admin@example.com", Recorder: rec}, client)
			posture, err := c.Collect(t.Context(), componentsdk.LevelTrust)
			if err != nil {
				t.Fatal(err)
			}
			posture.OrgDomain = strPtr("example.com")
			da := posture.ToIDPPosture().DeviceAccess
			c.recordIDPPostureGaps(posture, componentsdk.LevelTrust)
			var gap *componentsdk.Gap
			for _, g := range rec.Gaps() {
				if g.Path == idpPosturePath && g.Pointer == "/device_access/managed_device_required" {
					gap = &g
				}
			}
			switch {
			case tc.wantGap && (da != nil || gap == nil || gap.Code != componentsdk.CodeUnsupported):
				t.Errorf("device_access = %+v, gap = %+v; want the value left out with unsupported", da, gap)
			case !tc.wantGap && (da == nil || da.ManagedDeviceRequired == nil || !*da.ManagedDeviceRequired || gap != nil):
				t.Errorf("device_access = %+v, gap = %+v; want true with no gap", da, gap)
			}
		})
	}
}
