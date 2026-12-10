package collector

import (
	"context"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/locktivity/epack-collector-google-workspace/internal/googleworkspace"
	"github.com/locktivity/epack/componentsdk"
)

// ssoSignIn is the tenant's SAML profiles, or profilesErr, and why the
// normalized MFA values are left out, as OrgPosture.thirdPartySSO says.
type ssoSignIn struct {
	profiles      []googleworkspace.SAMLProfile
	profilesErr   error
	thirdPartySSO *missing
}

// readSSO lists the SAML profiles and, when there is one, the SSO
// assignments that say which org units and groups sign in through it. When
// an assignment sends any active user to a third-party identity provider,
// thirdPartySSO says why the MFA values are left out. users are the active
// users from the user scan, or usersErr.
func (c *Collector) readSSO(ctx context.Context, scope scanScope, users []activeUser, usersErr error) ssoSignIn {
	var s ssoSignIn
	s.profilesErr = c.client.ListSAMLProfiles(ctx, func(batch []googleworkspace.SAMLProfile) error {
		s.profiles = append(s.profiles, batch...)
		return nil
	})
	if s.profilesErr != nil {
		c.warnSurfaceScan("domain_settings:sso", "cloud-identity.inboundsso.readonly", "Super Admin", s.profilesErr)
		s.thirdPartySSO = failed(s.profilesErr)
		return s
	}
	if len(s.profiles) == 0 {
		return s
	}
	var assignments []googleworkspace.SSOAssignment
	err := c.client.ListSSOAssignments(ctx, func(batch []googleworkspace.SSOAssignment) error {
		assignments = append(assignments, batch...)
		return nil
	})
	if err != nil {
		c.warnSurfaceScan("sso_assignments", "cloud-identity.inboundsso.readonly", "Super Admin", err)
		s.thirdPartySSO = failed(err)
		return s
	}
	providers := samlProviders(s.profiles, assignments)
	if len(providers) == 0 {
		return s
	}
	if usersErr != nil {
		s.thirdPartySSO = failed(usersErr)
		return s
	}
	covered, err := c.ssoCoveredUsers(ctx, scope, assignments, users)
	if err != nil {
		c.warn("SSO assignments name org units or groups whose users could not be read, so the MFA values are left out: %s", c.errorText(err))
		s.thirdPartySSO = failed(err)
		return s
	}
	if covered > 0 {
		s.thirdPartySSO = &missing{code: componentsdk.CodeUnsupported, detail: fmt.Sprintf(
			"The SSO assignments send %s to %s, and that identity provider decides whether they use MFA, "+
				"so Google 2-Step Verification does not cover them.",
			pluralUsers(covered), strings.Join(providers, " and "))}
	}
	return s
}

func pluralUsers(n int) string {
	if n == 1 {
		return "1 active user"
	}
	return fmt.Sprintf("%d active users", n)
}

// thirdPartyMode reports whether an assignment's SSO mode can send its users
// to a third-party identity provider. SSO_OFF is the one mode that cannot; a
// mode the collector does not know counts as one that can.
func thirdPartyMode(mode string) bool {
	return mode != "SSO_OFF"
}

// ssoCoveredUsers counts the active users an SSO assignment sends to a
// third-party identity provider. An org unit's assignment applies to the
// org units under it, down to the nearest one with an assignment of its own.
// A group's assignment applies to its members, including those of nested
// groups. Whatever the collector cannot place counts as covered: an
// assignment with no target, an org unit it cannot find, a user with no org
// unit or ID, and a group member that is the whole customer or has no type.
// The count can therefore be too high, never too low. A group's SSO_OFF
// assignment, which can turn SSO off for users in a covered org unit, is
// not applied, for the same reason.
func (c *Collector) ssoCoveredUsers(ctx context.Context, scope scanScope, assignments []googleworkspace.SSOAssignment, users []activeUser) (int, error) {
	unitModes := map[string]string{}
	var groups []string
	needUnits := false
	for _, a := range assignments {
		switch {
		case a.TargetGroup != "":
			if thirdPartyMode(a.SSOMode) {
				groups = append(groups, a.TargetGroup)
			}
		case a.TargetOrgUnit != "":
			unitModes[a.TargetOrgUnit] = a.SSOMode
			needUnits = needUnits || thirdPartyMode(a.SSOMode)
		default:
			if thirdPartyMode(a.SSOMode) {
				return len(users), nil
			}
		}
	}

	covered := make([]bool, len(users))
	if needUnits {
		units, err := c.listOrgUnits(ctx, scope)
		if err != nil {
			return 0, err
		}
		pathModes, everyone := orgUnitModes(units, unitModes)
		if everyone {
			return len(users), nil
		}
		for i, u := range users {
			covered[i] = u.orgUnitPath == "" || thirdPartyMode(nearestMode(pathModes, u.orgUnitPath))
		}
	}

	slices.Sort(groups)
	for _, group := range slices.Compact(groups) {
		members := map[string]bool{}
		everyone := false
		err := c.client.ListGroupUsers(ctx, strings.TrimPrefix(group, "groups/"), func(batch []googleworkspace.GroupUser) error {
			for _, m := range batch {
				if m.Type == "" || m.Type == "CUSTOMER" || m.ID == "" {
					everyone = true
				}
				members[m.ID] = true
			}
			return nil
		})
		if err != nil {
			return 0, err
		}
		if everyone {
			return len(users), nil
		}
		for i, u := range users {
			covered[i] = covered[i] || u.id == "" || members[u.id]
		}
	}

	count := 0
	for _, yes := range covered {
		if yes {
			count++
		}
	}
	return count, nil
}

// orgUnitModes maps each org unit path that has an assignment to the
// assignment's SSO mode. modes is keyed by the assignments' targets, such as
// orgUnits/03ph8a2z1, where the Directory API writes the ID as id:03ph8a2z1.
// The root org unit is not in the list, and its ID is the parent ID of the
// org units under it. everyone is true when an assignment
// that can send users to a third-party identity provider names an org unit
// the list does not place.
func orgUnitModes(units []googleworkspace.OrgUnit, modes map[string]string) (pathModes map[string]string, everyone bool) {
	paths := orgUnitPaths(units)
	pathModes = map[string]string{}
	for target, mode := range modes {
		path := paths[target]
		if path == "" {
			if thirdPartyMode(mode) {
				return nil, true
			}
			continue
		}
		pathModes[path] = mode
	}
	return pathModes, false
}

// orgUnitPaths maps the Cloud Identity name of each org unit in units, such
// as orgUnits/03ph8a2z1, to its path. The root org unit is not in the list,
// and its ID is the parent ID of the org units under it.
func orgUnitPaths(units []googleworkspace.OrgUnit) map[string]string {
	paths := map[string]string{}
	for _, u := range units {
		if u.ID != "" {
			paths[orgUnitTarget(u.ID)] = u.Path
		}
		if u.ParentPath == "/" && u.ParentID != "" {
			paths[orgUnitTarget(u.ParentID)] = "/"
		}
	}
	return paths
}

// orgUnitTarget is the Cloud Identity name of the org unit with Directory ID
// id.
func orgUnitTarget(id string) string {
	return "orgUnits/" + strings.TrimPrefix(id, "id:")
}

// nearestMode is the SSO mode of the assignment nearest the org unit at
// path: its own, or that of the closest org unit above it. It is SSO_OFF
// when no org unit on the way to the root has an assignment.
func nearestMode(pathModes map[string]string, path string) string {
	for {
		if mode, ok := pathModes[path]; ok {
			return mode
		}
		if path == "/" || path == "" {
			return "SSO_OFF"
		}
		i := strings.LastIndex(path, "/")
		if i <= 0 {
			path = "/"
		} else {
			path = path[:i]
		}
	}
}

// samlProviders names the identity providers that assignments send users
// to: each profile a SAML_SSO assignment uses, by its display name and
// entity ID, and the domain-wide SSO profile a DOMAIN_WIDE_SAML_IF_ENABLED
// assignment uses.
func samlProviders(profiles []googleworkspace.SAMLProfile, assignments []googleworkspace.SSOAssignment) []string {
	var names []string
	add := func(name string) {
		if !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	for _, a := range assignments {
		switch a.SSOMode {
		case "SAML_SSO":
			name := a.Profile
			for _, p := range profiles {
				if p.Name == a.Profile {
					name = fmt.Sprintf("%s (%s)", p.DisplayName, p.IdpEntityID)
				}
			}
			add(name)
		case "DOMAIN_WIDE_SAML_IF_ENABLED":
			add("the domain-wide SSO profile")
		}
	}
	return names
}

// scanDomainSettings collects the domain + SSO surface (audit and above). Audit
// emits the SSO-configured flag, SAML-profile and verified-domain counts, and
// per-profile and per-domain inventories; internal adds the SSO service host
// (host only). Signing certs, metadata XML, and full SSO URLs are never
// emitted. The SAML and domain halves are left out independently when they
// cannot be read. Returns nil at trust or if both halves fail.
func (c *Collector) scanDomainSettings(ctx context.Context, scope scanScope, sso ssoSignIn) *DomainSettings {
	if !scope.level.AtLeast(componentsdk.LevelAudit) {
		return nil
	}

	collectInventory := scope.level.AtLeast(componentsdk.LevelAudit)
	includeInternal := scope.level.AtLeast(componentsdk.LevelInternal)

	result := &DomainSettings{}

	profiles, samlErr := sso.profiles, sso.profilesErr
	if samlErr == nil {
		count := len(profiles)
		configured := count > 0
		result.SAMLProfileCount = &count
		result.SSOConfigured = &configured
		if collectInventory {
			for _, p := range profiles {
				row := SAMLProfileSummary{DisplayName: p.DisplayName, IdpEntityID: p.IdpEntityID}
				if includeInternal {
					row.SSOServiceHost = ssoServiceHost(p.SSOServiceURI)
				}
				result.SAMLProfiles = append(result.SAMLProfiles, row)
			}
		}
	}

	domains, domainErr := c.client.ListDomains(ctx, scope.customerID)
	if domainErr != nil {
		c.warnSurfaceScan("domain_settings:domains", "admin.directory.domain.readonly", "Super Admin", domainErr)
	} else {
		verified := 0
		for _, d := range domains {
			if d.Verified {
				verified++
			}
			if d.IsPrimary {
				result.PrimaryDomain = d.DomainName
			}
			if collectInventory {
				result.Domains = append(result.Domains, DomainSummary{
					DomainName: d.DomainName,
					Verified:   d.Verified,
					Primary:    d.IsPrimary,
				})
			}
		}
		result.VerifiedDomainCount = &verified
	}

	if samlErr != nil && domainErr != nil {
		c.gaps.leaveOut(failed(samlErr), "/domain_settings")
		return nil
	}
	if samlErr != nil {
		c.gaps.leaveOut(failed(samlErr), "/domain_settings/sso_configured", "/domain_settings/saml_profile_count", "/domain_settings/saml_profiles")
	}
	if domainErr != nil {
		c.gaps.leaveOut(failed(domainErr), "/domain_settings/verified_domain_count", "/domain_settings/primary_domain", "/domain_settings/domains")
	}
	return result
}

// ssoServiceHost returns the host of an IdP single-sign-on URL, never the full
// URL or its query. An unparseable value yields "".
func ssoServiceHost(rawURL string) string {
	if rawURL == "" {
		return ""
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return parsed.Hostname()
}
