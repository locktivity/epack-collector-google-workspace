package collector

import (
	"slices"

	"github.com/locktivity/epack/componentsdk/collectortest"

	"github.com/locktivity/epack-collector-google-workspace/internal/googleworkspace"
)

// protoJSON is where Google says its APIs leave a field at its default out of
// the JSON they send: an empty list, a false boolean, a zero number.
const protoJSON = "https://protobuf.dev/programming-guides/json/"

// kitOmissions are the fields Google leaves out of an answer to mean a value,
// which the collector reads as that value. The fields every answer holds are
// in googleworkspace.RequiredFields, which fails a call that lacks one.
func kitOmissions() []collectortest.Omission {
	noneListed := func(op, field, what string) collectortest.Omission {
		return collectortest.Omission{Operation: op, Field: field, Reason: "Google leaves an empty list out of the answer, so an answer without " + what + " lists none. " + protoJSON}
	}
	return []collectortest.Omission{
		noneListed(googleworkspace.OpGroupsList, "/groups", "groups"),
		noneListed(googleworkspace.OpOrgUnitsList, "/organizationUnits", "organizationUnits"),
		noneListed(googleworkspace.OpMobileDevicesList, "/mobiledevices", "mobiledevices"),
		noneListed(googleworkspace.OpChromeOSDevicesList, "/chromeosdevices", "chromeosdevices"),
		noneListed(googleworkspace.OpAccessPoliciesList, "/accessPolicies", "accessPolicies"),
		noneListed(googleworkspace.OpAccessLevelsList, "/accessLevels", "accessLevels"),
		noneListed(googleworkspace.OpSAMLProfilesList, "/inboundSamlSsoProfiles", "inboundSamlSsoProfiles"),
		noneListed(googleworkspace.OpVaultMattersList, "/matters", "matters"),
		noneListed(googleworkspace.OpVaultHoldsList, "/holds", "holds"),
		noneListed(googleworkspace.OpSSOAssignmentsList, "/inboundSsoAssignments", "inboundSsoAssignments"),
		noneListed(googleworkspace.OpUserAssignmentsList, "/items", "items"),
		noneListed(googleworkspace.OpActivitiesList, "/items/*/events", "events"),
		noneListed(googleworkspace.OpActivitiesList, "/items/*/events/*/parameters", "parameters"),
		noneListed(googleworkspace.OpAccessEventsList, "/items/*/events", "events"),
		noneListed(googleworkspace.OpAccessEventsList, "/items/*/events/*/parameters", "parameters"),
		{
			Operation: googleworkspace.OpUserAssignmentsList, Field: "/items/*/expirationDetails",
			Reason: "Google sets expirationDetails only on a role assignment that expires, so an assignment without it is standing. https://developers.google.com/workspace/admin/directory/reference/rest/v1/roleAssignments",
		},
		{
			Operation: googleworkspace.OpUsageReportGet, Field: "/usageReports/*/parameters/*/intValue",
			Reason: "Google leaves intValue out of a parameter whose count is 0, as the google-workspace sandbox's usage report does for its locked and archived accounts. " + protoJSON,
		},
		{
			Operation: googleworkspace.OpOrgUnitsList, Field: "/organizationUnits/*/blockInheritance",
			Reason: "Google deprecated blockInheritance and no longer lets an admin set it, so an org unit without it inherits its parent's settings. https://developers.google.com/workspace/admin/directory/reference/rest/v1/orgunits",
		},
		{
			Operation: googleworkspace.OpRolesList, Field: "/items/*/isSystemRole",
			Reason: "Google marks only its own predefined roles with isSystemRole, so a role without it is one an admin made. https://developers.google.com/workspace/admin/directory/reference/rest/v1/roles",
		},
		{
			Operation: googleworkspace.OpMobileDevicesList, Field: "/mobiledevices/*/lastSync",
			Reason: "A device that has never synced has no last sync time, and /endpoint/not_synced_30d counts it as not synced, as its definition says. https://developers.google.com/workspace/admin/directory/reference/rest/v1/mobiledevices",
		},
		{
			Operation: googleworkspace.OpChromeOSDevicesList, Field: "/chromeosdevices/*/lastSync",
			Reason: "A device that has never synced has no last sync time, and /endpoint/not_synced_30d counts it as not synced, as its definition says. https://developers.google.com/workspace/admin/directory/reference/rest/v1/chromeosdevices",
		},
		{
			Operation: googleworkspace.OpAccessLevelsList, Field: "/accessLevels/*/basic/conditions/*/devicePolicy",
			Reason: "A condition without a device policy allows every device: Google documents that all devices are allowed when devicePolicy is not specified. https://cloud.google.com/access-context-manager/docs/reference/rest/v1/accessPolicies.accessLevels#condition",
		},
		{
			Operation: googleworkspace.OpAccessLevelsList, Field: "/accessLevels/*/basic/conditions/*/devicePolicy/allowedDeviceManagementLevels",
			Reason: "Google documents that an empty list of device management levels allows all of them, and leaves the empty list out. https://cloud.google.com/access-context-manager/docs/reference/rest/v1/accessPolicies.accessLevels#devicepolicy",
		},
		{
			Operation: googleworkspace.OpAccessLevelsList, Field: "/accessLevels/*/basic/conditions/*/devicePolicy/osConstraints",
			Reason: "Google documents that an empty list of OS constraints allows every OS and version, and leaves the empty list out. https://cloud.google.com/access-context-manager/docs/reference/rest/v1/accessPolicies.accessLevels#devicepolicy",
		},
		{
			Operation: googleworkspace.OpAccessLevelsList, Field: "/accessLevels/*/basic/conditions/*/devicePolicy/requireScreenlock",
			Reason: "Google documents that requireScreenlock defaults to false, and leaves a false boolean out. https://cloud.google.com/access-context-manager/docs/reference/rest/v1/accessPolicies.accessLevels#devicepolicy",
		},
		{
			Operation: googleworkspace.OpPoliciesList, Field: "/policies/*/setting/value/allowLessSecureApps",
			Reason: "Google leaves a false boolean out of a setting's value, so a less secure apps policy without allowLessSecureApps blocks them. https://cloud.google.com/identity/docs/concepts/supported-policy-api-settings",
		},
		{
			Operation: googleworkspace.OpPoliciesList, Field: "/policies/*/setting/value/allowReuse",
			Reason: "Google leaves a false boolean out of a setting's value, so a password policy without allowReuse does not let users reuse a password. https://cloud.google.com/identity/docs/concepts/supported-policy-api-settings",
		},
	}
}

// kitPopulations are the lists whose emptiness means there are none of what
// they list.
func kitPopulations() []collectortest.Population {
	none := func(op, list, reason string) collectortest.Population {
		return collectortest.Population{Operation: op, List: list, Reason: reason}
	}
	return []collectortest.Population{
		none(googleworkspace.OpGroupsList, "/groups", "An empty groups list means the tenant has no groups."),
		none(googleworkspace.OpOrgUnitsList, "/organizationUnits", "An empty list means the tenant has no org unit below its root, which the list leaves out."),
		none(googleworkspace.OpMobileDevicesList, "/mobiledevices", "An empty list means no mobile device is managed."),
		none(googleworkspace.OpChromeOSDevicesList, "/chromeosdevices", "An empty list means no Chrome OS device is managed."),
		none(googleworkspace.OpAccessPoliciesList, "/accessPolicies", "An empty list means the organization has no access policy."),
		none(googleworkspace.OpAccessLevelsList, "/accessLevels", "An empty list means the access policy has no access levels."),
		none(googleworkspace.OpAccessLevelsList, "/accessLevels/*/basic/conditions/*/devicePolicy/allowedDeviceManagementLevels", "Google documents that an empty list of device management levels allows all of them."),
		none(googleworkspace.OpAccessLevelsList, "/accessLevels/*/basic/conditions/*/devicePolicy/osConstraints", "Google documents that an empty list of OS constraints allows every OS and version."),
		none(googleworkspace.OpSAMLProfilesList, "/inboundSamlSsoProfiles", "An empty list means no SAML profile is configured."),
		none(googleworkspace.OpSSOAssignmentsList, "/inboundSsoAssignments", "An empty list means no org unit or group signs in through a SAML profile."),
		none(googleworkspace.OpRolesList, "/items/*/rolePrivileges", "A role with an empty privileges list grants nothing."),
		none(googleworkspace.OpUserAssignmentsList, "/items", "An empty list means the user holds no admin role, directly or through a group."),
		none(googleworkspace.OpActivitiesList, "/items", "An empty list means no activity of the kind asked for happened in the window."),
		none(googleworkspace.OpActivitiesList, "/items/*/events", "An activity with an empty events list records no event."),
		none(googleworkspace.OpActivitiesList, "/items/*/events/*/parameters", "An event with an empty parameters list carries no parameter."),
		none(googleworkspace.OpAccessEventsList, "/items", "An empty list means no Context-Aware Access denial happened in the window."),
		none(googleworkspace.OpAccessEventsList, "/items/*/events", "An activity with an empty events list records no event."),
		none(googleworkspace.OpAccessEventsList, "/items/*/events/*/parameters", "An event with an empty parameters list carries no parameter."),
		none(googleworkspace.OpVaultMattersList, "/matters", "An empty list means the tenant has no Vault matters."),
		none(googleworkspace.OpVaultHoldsList, "/holds", "An empty list means the matter has no holds."),
	}
}

// privilegedOmissions and privilegedPopulations are the declarations only
// privilegedSignInSuite needs: its tenant's admins sign in through policies
// that limit their 2-Step Verification methods, and through an admins group.
func privilegedOmissions() []collectortest.Omission {
	return []collectortest.Omission{
		{
			Operation: googleworkspace.OpUserUsageReportGet, Field: "/usageReports/*/parameters/*/intValue",
			Reason: "Google leaves intValue out of a parameter whose count is 0, as the google-workspace sandbox's usage report does for a user with no passkey. " + protoJSON,
		},
		{
			Operation: googleworkspace.OpMembersList, Field: "/members",
			Reason: "Google leaves an empty list out of the answer, so an answer without members lists none. " + protoJSON,
		},
		{
			Operation: googleworkspace.OpPoliciesList, Field: "/policies/*/policyQuery/sortOrder",
			Reason: "Google leaves a zero sort order out of the answer, so a policy without one sorts at 0. " + protoJSON,
		},
		{
			Operation: googleworkspace.OpPoliciesList, Field: "/policies/*/setting/value/allowedSignInFactorSet",
			Reason: "Google leaves allowedSignInFactorSet out when it is ALL, its default, so a policy without it allows every 2-Step Verification method. https://cloud.google.com/identity/docs/concepts/supported-policy-api-settings",
		},
	}
}

func privilegedPopulations() []collectortest.Population {
	return []collectortest.Population{
		{Operation: googleworkspace.OpMembersList, List: "/members", Reason: "An empty members list means the group has no members."},
		{Operation: googleworkspace.OpPoliciesList, List: "/policies", Reason: "An empty list means the Policy API has no policy of the setting type asked for."},
	}
}

// withoutDeclared removes from s the Omissions and Populations of the
// operations, or the "operation field" pairs, that no value in its
// scenarios moves with, since the kit fails a declaration nothing needs.
func withoutDeclared(s *collectortest.Suite, drop ...string) {
	dropped := func(op, field string) bool {
		return slices.Contains(drop, op) || slices.Contains(drop, op+" "+field)
	}
	s.Omissions = slices.DeleteFunc(slices.Clone(s.Omissions), func(o collectortest.Omission) bool { return dropped(o.Operation, o.Field) })
	s.Populations = slices.DeleteFunc(slices.Clone(s.Populations), func(p collectortest.Population) bool { return dropped(p.Operation, p.List) })
}
