package collector

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/locktivity/epack-collector-google-workspace/internal/googleworkspace"
	"github.com/locktivity/epack/componentsdk"
)

// unplacedFactorPolicy is why phishing_resistant_required_for_privileged is
// left out when a policy's targets cannot be placed.
const unplacedFactorPolicy = "A 2-Step Verification methods policy names an org unit or group whose users the collector cannot place, " +
	"so it cannot tell whether the policy applies to each privileged user."

// privilegedAdmins returns the admins known to be privileged, as
// countPrivileged counts them.
func (r adminRoles) privilegedAdmins(admins []adminUser) []adminUser {
	var out []adminUser
	for _, a := range admins {
		if yes, _ := r.privileged(a); yes {
			out = append(out, a)
		}
	}
	return out
}

// readPrivilegedSignIn works out the privileged users' phishing-resistant
// sign-in: how many have a passkey or a security key, and whether policy
// lets each of them sign in only with a passkey. privileged are the admins
// known to be privileged. When some admins' roles were not read, neither is
// known, except that a privileged user not enforced in 2-Step Verification
// shows passkeys are not required. Nothing is read when an SSO assignment
// may send a privileged delegated admin to a third-party identity provider,
// since ToIDPPosture leaves both out then.
func (c *Collector) readPrivilegedSignIn(ctx context.Context, scope scanScope, posture *OrgPosture, privileged []adminUser, reportDate string, reportErr error) {
	n := &posture.counts
	unenforced := slices.ContainsFunc(privileged, func(a adminUser) bool { return !a.enforced })
	if n.privileged == nil {
		why := failed(n.privilegedErr)
		n.phishingResistantWhy, n.phishingResistantUnread = why, n.privilegedUnread
		if unenforced {
			n.phishingRequired = boolPtr(false)
		} else {
			n.phishingRequiredWhy, n.phishingRequiredUnread = why, n.privilegedUnread
		}
		return
	}
	if len(privileged) == 0 {
		n.phishingResistant = intPtr(0)
		return
	}
	if posture.thirdPartySSO != nil && delegatedPrivileged(posture) {
		return
	}
	n.phishingResistant, n.phishingResistantWhy, n.phishingResistantUnread = c.countPhishingResistant(ctx, scope, privileged, reportDate, reportErr)
	if unenforced {
		n.phishingRequired = boolPtr(false)
		return
	}
	n.phishingRequired, n.phishingRequiredWhy = c.passkeyOnly(ctx, scope, privileged)
}

// countPhishingResistant counts the privileged users with a passkey or a
// security key, from each one's usage report on date, the date of the
// customer usage report. When that report failed with reportErr, nothing is
// read. When a user's report could not be read, the count is nil and unread
// counts those users.
func (c *Collector) countPhishingResistant(ctx context.Context, scope scanScope, privileged []adminUser, date string, reportErr error) (count *int, why *missing, unread int) {
	if reportErr != nil {
		return nil, failed(reportErr), 0
	}
	var n int
	var firstErr error
	for _, a := range privileged {
		yes, err := c.phishingResistant(ctx, scope, a.id, date)
		if err != nil {
			if firstErr == nil {
				firstErr = err
				c.warnSurfaceScan("privileged_usage_reports", "admin.reports.usage.readonly", "a role with the Reports privilege (or Super Admin)", err)
			}
			unread++
			continue
		}
		if yes {
			n++
		}
	}
	if unread > 0 {
		return nil, failed(firstErr), unread
	}
	return &n, nil, 0
}

// phishingResistant reports whether the user with Directory ID userID has a
// passkey or a security key enrolled, from their usage report on date. Both
// are FIDO credentials, and Google's "Only security key" 2-Step Verification
// method accepts either. A report with no data for the user, or only
// partial data, fails, since a count read as 0 there may not be one.
func (c *Collector) phishingResistant(ctx context.Context, scope scanScope, userID, date string) (bool, error) {
	report, err := c.client.GetUserUsageReport(ctx, scope.customerID, userID, date)
	if err != nil {
		return false, err
	}
	if hasDataNotAvailableWarning(report.Warnings) || slices.ContainsFunc(report.Warnings, isPartialDataWarning) {
		return false, componentsdk.CodeError(componentsdk.CodeVendorError, fmt.Errorf("a privileged user's usage report for %s has no complete data", date))
	}
	if len(report.Missing) > 0 {
		return false, invalidResponse("a privileged user's usage report for %s has no %s", date, strings.Join(report.Missing, " or "))
	}
	return report.NumPasskeysEnrolled+report.NumSecurityKeys > 0, nil
}

// passkeyOnly reports whether policy lets each privileged user sign in only
// with a passkey, as effectiveFactorSet resolves each one's set. The sets
// that add a security code do not count, since a security code is a
// one-time code the user types.
func (c *Collector) passkeyOnly(ctx context.Context, scope scanScope, privileged []adminUser) (*bool, *missing) {
	var policies []googleworkspace.FactorPolicy
	err := c.client.ListFactorPolicies(ctx, scope.customerID, func(batch []googleworkspace.FactorPolicy) error {
		policies = append(policies, batch...)
		return nil
	})
	if err != nil {
		c.warnSurfaceScan("two_step_verification_methods", "cloud-identity.policies.readonly", "Super Admin", err)
		return nil, failed(err)
	}
	var paths map[string]string
	if slices.ContainsFunc(policies, func(p googleworkspace.FactorPolicy) bool { return p.OrgUnit != "" }) {
		units, err := c.listOrgUnits(ctx, scope)
		if err != nil {
			c.warn("2-Step Verification methods policies name org units that could not be read, so phishing_resistant_required_for_privileged is left out: %s", c.errorText(err))
			return nil, failed(err)
		}
		paths = orgUnitPaths(units)
	}
	groups := map[string]groupMembers{}
	for _, p := range policies {
		if _, read := groups[p.Group]; p.Group == "" || read {
			continue
		}
		members, err := c.readGroupMembers(ctx, p.Group)
		if err != nil {
			c.warn("2-Step Verification methods policies name groups whose users could not be read, so phishing_resistant_required_for_privileged is left out: %s", c.errorText(err))
			return nil, failed(err)
		}
		groups[p.Group] = members
	}
	unknown := false
	for _, a := range privileged {
		set, ok := effectiveFactorSet(policies, paths, groups, a)
		switch {
		case !ok:
			unknown = true
		case set != googleworkspace.FactorSetPasskeyOnly:
			return boolPtr(false), nil
		}
	}
	if unknown {
		return nil, &missing{code: componentsdk.CodeNotRead, detail: unplacedFactorPolicy}
	}
	return boolPtr(true), nil
}

// groupMembers are a group's users by Directory ID, nested groups included.
// everyone is true when the whole customer is a member, and unplaced when a
// member has no ID or type.
type groupMembers struct {
	ids                map[string]bool
	everyone, unplaced bool
}

// readGroupMembers reads the members of the group a policy names, such as
// groups/01x0gk37.
func (c *Collector) readGroupMembers(ctx context.Context, group string) (groupMembers, error) {
	m := groupMembers{ids: map[string]bool{}}
	err := c.client.ListGroupUsers(ctx, strings.TrimPrefix(group, "groups/"), func(batch []googleworkspace.GroupUser) error {
		for _, u := range batch {
			switch {
			case u.Type == "CUSTOMER":
				m.everyone = true
			case u.Type == "" || u.ID == "":
				m.unplaced = true
			default:
				m.ids[u.ID] = true
			}
		}
		return nil
	})
	return m, err
}

// effectiveFactorSet is the set of 2-Step Verification methods policy
// allows admin a, as the Policy API resolves it: of the policies that apply
// to a, the one with the greatest sort order. A policy applies when a is in
// its org unit or one under it, and, for a group's policy, a member of the
// group. With no policy, the set is Google's default, ALL. ok is false when
// whether a policy applies is unknown: its org unit is not in paths, a has
// no org unit, or its group has a member the collector cannot place.
func effectiveFactorSet(policies []googleworkspace.FactorPolicy, paths map[string]string, groups map[string]groupMembers, a adminUser) (set string, ok bool) {
	set = googleworkspace.FactorSetAll
	var best float64
	found := false
	for _, p := range policies {
		if p.Group != "" {
			m := groups[p.Group]
			if !m.everyone && !m.ids[a.id] {
				if m.unplaced {
					return "", false
				}
				continue
			}
		}
		if p.OrgUnit != "" {
			unit, mapped := paths[p.OrgUnit]
			if !mapped || a.orgUnitPath == "" {
				return "", false
			}
			if !withinOrgUnit(a.orgUnitPath, unit) {
				continue
			}
		}
		// On a tie, the other set wins over passkey only, so a tie never
		// reads as passkeys required.
		if !found || p.SortOrder > best || (p.SortOrder == best && p.FactorSet != googleworkspace.FactorSetPasskeyOnly) {
			set, best, found = p.FactorSet, p.SortOrder, true
		}
	}
	return set, true
}

// withinOrgUnit reports whether the org unit at path is unit or under it.
func withinOrgUnit(path, unit string) bool {
	return unit == "/" || path == unit || strings.HasPrefix(path, unit+"/")
}
