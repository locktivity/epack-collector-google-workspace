package collector

import (
	"context"
	"errors"
	"testing"

	"github.com/locktivity/epack-collector-google-workspace/internal/googleworkspace"
	"github.com/locktivity/epack/componentsdk"
)

// standingRoles has the Super Admin role, a role that can update users, and
// one that can only read them.
func standingRoles(assignments map[string][]googleworkspace.RoleAssignment) adminRoles {
	return adminRoles{
		byID: map[string]googleworkspace.Role{
			"super":  {ID: "super", IsSuperAdmin: true, Privileges: []string{"SUPER_ADMIN"}},
			"update": {ID: "update", Privileges: []string{"USERS_UPDATE"}},
			"read":   {ID: "read", Privileges: []string{"USERS_RETRIEVE"}},
		},
		assignments: assignments,
	}
}

func TestCountStanding(t *testing.T) {
	const ends = "2026-05-01T00:00:00Z"
	assign := func(role, expire string) googleworkspace.RoleAssignment {
		return googleworkspace.RoleAssignment{RoleID: role, ExpireTime: expire}
	}
	super := adminUser{id: "s", super: true}
	delegated := adminUser{id: "d"}
	cases := []struct {
		name        string
		admins      []adminUser
		roles       adminRoles
		wantCount   *int
		wantPresent *bool
		wantUnread  int
	}{
		{
			name:   "a role with no end is standing",
			admins: []adminUser{super, delegated},
			roles: standingRoles(map[string][]googleworkspace.RoleAssignment{
				"s": {assign("super", "")}, "d": {assign("update", "")},
			}),
			wantCount: intPtr(2), wantPresent: boolPtr(true),
		},
		{
			name:   "a role that ends is not standing",
			admins: []adminUser{super, delegated},
			roles: standingRoles(map[string][]googleworkspace.RoleAssignment{
				"s": {assign("super", ends)}, "d": {assign("update", ends)},
			}),
			wantCount: intPtr(0), wantPresent: boolPtr(false),
		},
		{
			name:   "a read-only role with no end does not count",
			admins: []adminUser{delegated},
			roles: standingRoles(map[string][]googleworkspace.RoleAssignment{
				"d": {assign("update", ends), assign("read", "")},
			}),
			wantCount: intPtr(0), wantPresent: boolPtr(false),
		},
		{
			name:      "a super admin with no Super Admin assignment read is standing",
			admins:    []adminUser{super},
			roles:     standingRoles(map[string][]googleworkspace.RoleAssignment{"s": {assign("update", ends)}}),
			wantCount: intPtr(1), wantPresent: boolPtr(true),
		},
		{
			name:   "unread with a known standing admin",
			admins: []adminUser{super, delegated},
			roles: func() adminRoles {
				r := standingRoles(map[string][]googleworkspace.RoleAssignment{"s": {assign("super", "")}})
				r.unread = map[string]error{"d": errors.New("denied")}
				return r
			}(),
			wantPresent: boolPtr(true), wantUnread: 1,
		},
		{
			name:       "no assignments read",
			admins:     []adminUser{super, delegated},
			roles:      standingRoles(nil),
			wantUnread: 2,
		},
		{
			name:      "no admins",
			roles:     standingRoles(nil),
			wantCount: intPtr(0), wantPresent: boolPtr(false),
		},
	}
	for _, tc := range cases {
		count, present, unread := countStanding(tc.admins, tc.roles)
		if showPtr(count) != showPtr(tc.wantCount) || showPtr(present) != showPtr(tc.wantPresent) || unread != tc.wantUnread {
			t.Errorf("%s: countStanding = %s, %s, %d; want %s, %s, %d", tc.name,
				showPtr(count), showPtr(present), unread, showPtr(tc.wantCount), showPtr(tc.wantPresent), tc.wantUnread)
		}
	}
}

func TestEffectiveFactorSet(t *testing.T) {
	paths := map[string]string{"orgUnits/root": "/", "orgUnits/eng": "/Eng", "orgUnits/backend": "/Eng/Backend"}
	groups := map[string]groupMembers{
		"groups/admins":   {ids: map[string]bool{"u1": true}},
		"groups/everyone": {everyone: true},
		"groups/unplaced": {ids: map[string]bool{"u1": true}, unplaced: true},
	}
	policy := func(unit, group string, sort float64, set string) googleworkspace.FactorPolicy {
		return googleworkspace.FactorPolicy{OrgUnit: unit, Group: group, SortOrder: sort, FactorSet: set}
	}
	const (
		all      = googleworkspace.FactorSetAll
		passkey  = googleworkspace.FactorSetPasskeyOnly
		noPhone  = googleworkspace.FactorSetNoTelephony
		withCode = googleworkspace.FactorSetPasskeyPlusSecurityCode
	)
	backend := adminUser{id: "u2", orgUnitPath: "/Eng/Backend"}
	root := adminUser{id: "u1", orgUnitPath: "/"}
	cases := []struct {
		name     string
		policies []googleworkspace.FactorPolicy
		admin    adminUser
		want     string
		wantOK   bool
	}{
		{"no policy gives Google's default", nil, backend, all, true},
		{"the nearest org unit's policy, by sort order", []googleworkspace.FactorPolicy{
			policy("orgUnits/root", "", 201, noPhone), policy("orgUnits/eng", "", 202, passkey),
		}, backend, passkey, true},
		{"a higher sort order wins over a nearer org unit", []googleworkspace.FactorPolicy{
			policy("orgUnits/eng", "", 202, passkey), policy("orgUnits/root", "", 203, withCode),
		}, backend, withCode, true},
		{"another org unit's policy does not apply", []googleworkspace.FactorPolicy{
			policy("orgUnits/eng", "", 202, passkey),
		}, root, all, true},
		{"a group's policy with a higher sort order overrides", []googleworkspace.FactorPolicy{
			policy("orgUnits/root", "", 201, noPhone), policy("orgUnits/root", "groups/admins", 204, passkey),
		}, root, passkey, true},
		{"a group's policy with a lower sort order does not", []googleworkspace.FactorPolicy{
			policy("orgUnits/root", "", 201, noPhone), policy("orgUnits/root", "groups/admins", 200, passkey),
		}, root, noPhone, true},
		{"a group's policy applies only to its members", []googleworkspace.FactorPolicy{
			policy("orgUnits/root", "groups/admins", 204, passkey),
		}, backend, all, true},
		{"a group of the whole customer applies to everyone", []googleworkspace.FactorPolicy{
			policy("orgUnits/root", "groups/everyone", 204, passkey),
		}, backend, passkey, true},
		{"a tie never reads as passkey only", []googleworkspace.FactorPolicy{
			policy("orgUnits/eng", "", 202, passkey), policy("orgUnits/root", "", 202, noPhone),
		}, backend, noPhone, true},
		{"an org unit the list does not hold is unknown", []googleworkspace.FactorPolicy{
			policy("orgUnits/eng", "", 202, passkey), policy("orgUnits/gone", "", 201, all),
		}, backend, "", false},
		{"a group with a member that cannot be placed is unknown to others", []googleworkspace.FactorPolicy{
			policy("orgUnits/root", "groups/unplaced", 204, passkey),
		}, backend, "", false},
		{"a user with no org unit is unknown", []googleworkspace.FactorPolicy{
			policy("orgUnits/root", "", 201, passkey),
		}, adminUser{id: "u3"}, "", false},
	}
	for _, tc := range cases {
		got, ok := effectiveFactorSet(tc.policies, paths, groups, tc.admin)
		if got != tc.want || ok != tc.wantOK {
			t.Errorf("%s: effectiveFactorSet = %q, %t; want %q, %t", tc.name, got, ok, tc.want, tc.wantOK)
		}
	}
}

func TestCountPhishingResistant(t *testing.T) {
	admins := []adminUser{{id: "passkey"}, {id: "key"}, {id: "none"}}
	reports := map[string]googleworkspace.UserUsageReport{
		"passkey": {NumPasskeysEnrolled: 2},
		"key":     {NumSecurityKeys: 1},
		"none":    {},
	}
	run := func(reports map[string]googleworkspace.UserUsageReport, reportErr error) (*int, *missing, int) {
		c := NewWithClient(Config{AdminEmail: "admin@example.com"}, &mockClient{userUsageReports: reports})
		return c.countPhishingResistant(context.Background(), scanScope{customerID: "C123"}, admins, "2026-04-06", reportErr)
	}

	count, why, unread := run(reports, nil)
	if showPtr(count) != "2" || why != nil || unread != 0 {
		t.Errorf("count = %s, why %+v, unread %d; want 2 with a passkey and a security key", showPtr(count), why, unread)
	}

	missingRow := map[string]googleworkspace.UserUsageReport{
		"passkey": reports["passkey"],
		"key":     {Missing: []string{"accounts:num_passkeys_enrolled", "accounts:num_security_keys"}},
		"none":    {Warnings: []googleworkspace.ReportWarning{{Code: "PARTIAL_DATA_AVAILABLE", Message: "Partial data is available"}}},
	}
	count, why, unread = run(missingRow, nil)
	if count != nil || why == nil || unread != 2 {
		t.Fatalf("count = %s, why %+v, unread %d; want nil over 2 unread users", showPtr(count), why, unread)
	}
	if code := componentsdk.Classify(why.err); code != componentsdk.CodeInvalidResponse {
		t.Errorf("a missing row gives %s, want invalid_response", code)
	}

	reportErr := componentsdk.CodeError(componentsdk.CodeVendorError, errors.New("no complete usage report"))
	count, why, unread = run(reports, reportErr)
	if count != nil || why == nil || !errors.Is(why.err, reportErr) || unread != 0 {
		t.Errorf("count = %s, why %+v, unread %d; want the customer report's error with nothing read", showPtr(count), why, unread)
	}
}

// passkeyOnly leaves the value out with the read's gap when a read fails,
// and with not_read when a policy names an org unit it cannot place.
func TestPasskeyOnlyLeavesOutWhatItCannotRead(t *testing.T) {
	admins := []adminUser{{id: "u1", orgUnitPath: "/", super: true, enforced: true}}
	units := []googleworkspace.OrgUnit{{ID: "id:eng", ParentID: "id:root", Path: "/Eng", ParentPath: "/"}}
	denied := componentsdk.CodeError(componentsdk.CodePermissionDenied, errors.New("listing policies"))
	cases := []struct {
		name     string
		client   *mockClient
		want     *bool
		wantCode componentsdk.Code
	}{
		{"passkeys only at the root", &mockClient{orgUnits: units, factorPolicies: []googleworkspace.FactorPolicy{
			{OrgUnit: "orgUnits/root", SortOrder: 201, FactorSet: googleworkspace.FactorSetPasskeyOnly},
		}}, boolPtr(true), ""},
		{"passkey plus a security code", &mockClient{orgUnits: units, factorPolicies: []googleworkspace.FactorPolicy{
			{OrgUnit: "orgUnits/root", SortOrder: 201, FactorSet: googleworkspace.FactorSetPasskeyPlusSecurityCode},
		}}, boolPtr(false), ""},
		{"policies refused", &mockClient{factorPoliciesErr: denied}, nil, componentsdk.CodePermissionDenied},
		{"org units refused", &mockClient{orgUnitsErr: denied, factorPolicies: []googleworkspace.FactorPolicy{
			{OrgUnit: "orgUnits/root", SortOrder: 201, FactorSet: googleworkspace.FactorSetPasskeyOnly},
		}}, nil, componentsdk.CodePermissionDenied},
		{"group members refused", &mockClient{orgUnits: units, groupUsersErr: denied, factorPolicies: []googleworkspace.FactorPolicy{
			{OrgUnit: "orgUnits/root", Group: "groups/admins", SortOrder: 201, FactorSet: googleworkspace.FactorSetPasskeyOnly},
		}}, nil, componentsdk.CodePermissionDenied},
		{"an org unit it cannot place", &mockClient{orgUnits: units, factorPolicies: []googleworkspace.FactorPolicy{
			{OrgUnit: "orgUnits/elsewhere", SortOrder: 201, FactorSet: googleworkspace.FactorSetPasskeyOnly},
		}}, nil, componentsdk.CodeNotRead},
	}
	for _, tc := range cases {
		c := NewWithClient(Config{AdminEmail: "admin@example.com"}, tc.client)
		got, why := c.passkeyOnly(context.Background(), scanScope{customerID: "C123"}, admins)
		if showPtr(got) != showPtr(tc.want) {
			t.Errorf("%s: passkeyOnly = %s, want %s", tc.name, showPtr(got), showPtr(tc.want))
		}
		var code componentsdk.Code
		switch {
		case why == nil:
		case why.err != nil:
			code = componentsdk.Classify(why.err)
		default:
			code = why.code
		}
		if code != tc.wantCode {
			t.Errorf("%s: gap code = %q, want %q", tc.name, code, tc.wantCode)
		}
	}
}
