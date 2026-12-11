package googleworkspace

import (
	"context"
	"time"
)

const DefaultCustomerKey = "my_customer"

// User captures the Google Workspace user fields used by the collector. The
// fields beyond the trust-level aggregates (org-unit path, creation time,
// agreed-to-terms, IP-allowlisted, change-password-at-next-login) are populated
// from the same directory.users.list pass and surfaced per-user at audit /
// internal. Per-user passkey / hardware-key registration and password strength
// are intentionally absent: the Directory API exposes those only as org-level
// aggregates (see the usage report), not per user.
type User struct {
	ID                        string
	PrimaryEmail              string
	Suspended                 bool
	Archived                  bool
	IsAdmin                   bool
	IsDelegatedAdmin          bool
	IsEnrolledIn2Sv           bool
	IsEnforcedIn2Sv           bool
	OrgUnitPath               string
	CreationTime              time.Time
	AgreedToTerms             bool
	IPWhitelisted             bool
	ChangePasswordAtNextLogin bool
	LastLoginTime             time.Time
	LastLoginMissing          bool
}

// Customer captures the tenant metadata used by the collector.
type Customer struct {
	ID            string
	PrimaryDomain string
}

// ReportWarning represents a warning returned by the Reports API in a 200 response.
type ReportWarning struct {
	Code    string
	Message string
}

// CustomerUsageReport holds the parsed accounts parameters from a customer usage report.
type CustomerUsageReport struct {
	Date     string
	Warnings []ReportWarning

	// Missing lists the requested parameters the report left out. Their
	// fields read 0 but were not reported.
	Missing []string

	NumUsers          int64
	NumSuspendedUsers int64
	NumArchivedUsers  int64

	Num7DayLogins  int64
	Num30DayLogins int64

	NumUsers2SVEnrolled  int64
	NumUsers2SVEnforced  int64
	NumUsers2SVProtected int64

	NumUsersWithPasskeysEnrolled int64
	NumSecurityKeys              int64

	NumUsersPasswordStrengthWeak       int64
	NumUsersPasswordLengthNonCompliant int64

	NumAuthorizedApps int64
	NumLockedUsers    int64
}

// UserUsageReport holds one user's accounts parameters from a user usage
// report. A parameter the report leaves out is listed in Missing, and a
// report with no row for the user lists every parameter.
type UserUsageReport struct {
	Warnings []ReportWarning
	Missing  []string

	NumPasskeysEnrolled int64
	NumSecurityKeys     int64
}

// ContextAwareAccessEvent captures the audit fields needed to detect
// Context-Aware Access deny events that cite device state.
type ContextAwareAccessEvent struct {
	OccurredAt             time.Time
	UserEmail              string
	Application            string
	BlockedAPIAccess       string
	AccessLevelApplied     string
	AccessLevelSatisfied   string
	AccessLevelUnsatisfied string
	DeviceID               string
	DeviceState            string
}

// SAMLProfile captures an inbound SAML SSO profile. SSOServiceURI is the full
// IdP single-sign-on URL; the collector emits only its host (never the full
// URL, signing certs, or metadata XML).
type SAMLProfile struct {
	Name          string
	DisplayName   string
	IdpEntityID   string
	SSOServiceURI string
}

// SSOAssignment says how the users of an org unit or a group sign in.
// SSOMode is SSO_OFF, SAML_SSO, or DOMAIN_WIDE_SAML_IF_ENABLED, and Profile
// names the SAML profile a SAML_SSO assignment uses.
type SSOAssignment struct {
	SSOMode       string
	Profile       string
	TargetOrgUnit string
	TargetGroup   string
}

// Domain captures a customer domain.
type Domain struct {
	DomainName string
	Verified   bool
	IsPrimary  bool
}

// VaultMatter captures a Vault eDiscovery matter.
type VaultMatter struct {
	MatterID string
	Name     string
	State    string
}

// VaultHold captures a Vault hold's metadata. The hold's search Query and
// account identifiers are never read or mapped (privileged eDiscovery data);
// only the corpus, an account count, and the org-unit-scoped flag are surfaced.
type VaultHold struct {
	HoldID        string
	MatterID      string
	Name          string
	Corpus        string
	AccountCount  int
	OrgUnitScoped bool
	UpdateTime    time.Time
}

// AuditEvent is a single flattened Reports API activity event, shared by the
// audit-log surfaces (admin / login / token / drive). Parameters carries the
// scalar event parameters; MultiParameters the list-valued ones. Forbidden
// payload fields (debug context, message/file contents) are never mapped.
type AuditEvent struct {
	Time            time.Time
	ActorEmail      string
	IPAddress       string
	Application     string
	Name            string
	Parameters      map[string]string
	MultiParameters map[string][]string
}

// AccessPolicy captures the Access Context Manager policy metadata used for
// optional Google Cloud config enrichment.
type AccessPolicy struct {
	Name   string
	Parent string
	Title  string
}

// AccessLevel captures the Access Context Manager access level details needed
// to summarize device-policy configuration. HasDevicePolicy is set when any
// condition has a device policy. The other device-policy fields come only
// from device policies that every request has to meet.
type AccessLevel struct {
	Name                          string
	Title                         string
	Custom                        bool
	HasDevicePolicy               bool
	RequiresScreenlock            bool
	RequiresAdminApproval         bool
	RequiresCorpOwned             bool
	AllowedDeviceManagementLevels []string
	AllowedEncryptionStatuses     []string
	OSConstraintCount             int

	// Rule details surfaced at internal. IP subnetworks and regions are access
	// gating configuration, not user PII.
	IPSubnetworks        []string
	Regions              []string
	RequiredAccessLevels []string
}

// Role captures an admin role definition. Custom roles are those with
// IsSystem=false (admin-defined rather than Google-provided seed roles).
type Role struct {
	ID             string
	Name           string
	Description    string
	PrivilegeCount int
	IsSystem       bool
	IsSuperAdmin   bool
	// Privileges are the names of the role's privileges, such as
	// USERS_RETRIEVE.
	Privileges []string
}

// RoleAssignment captures a single role grant to a user. ScopeType is
// "CUSTOMER" (whole-org) or "ORG_UNIT" (scoped to OrgUnitID). ExpireTime is
// when the grant ends, or "" for a grant with no end, which Google sends
// with no expirationDetails.
type RoleAssignment struct {
	AssignedTo string
	RoleID     string
	ScopeType  string
	OrgUnitID  string
	ExpireTime string
}

// Group captures a Google Workspace group. Settings fields (external-members,
// who-can-join/post) are populated separately from the Groups Settings API and
// are only fetched at audit and above.
type Group struct {
	Email              string
	Name               string
	Description        string
	DirectMembersCount int
	AdminCreated       bool
}

// GroupSettings captures the per-group settings relevant to posture.
type GroupSettings struct {
	AllowExternalMembers bool
	WhoCanJoin           string
	WhoCanPostMessage    string
}

// OrgUnit captures an organizational unit. BlockInheritance indicates the OU
// overrides inherited policy (the strongest policy-override signal available
// without the Workspace Policy API).
type OrgUnit struct {
	ID               string
	ParentID         string
	Path             string
	ParentPath       string
	Name             string
	Description      string
	BlockInheritance bool
}

// Device is a managed endpoint (mobile or Chrome OS). Device-identifying
// hardware fields (serial number, IMEI, MEID) are intentionally never read or
// mapped: compliance evidence about whether devices are managed does not
// require which specific hardware (re-identification / data-minimization).
type Device struct {
	Platform           string // "MOBILE" or "CHROME_OS"
	OS                 string // ANDROID / IOS / ... or CHROME_OS
	OSVersion          string
	Model              string
	OwnerEmail         string
	Status             string
	Compliant          *bool // nil when a mobile device reports no compromise status
	Encrypted          *bool // nil when a mobile device reports no encryption status
	ScreenLockEnforced *bool // nil when a mobile device reports no password status
	LastSync           time.Time
	LastSyncMissing    bool
}

// GroupMember captures a single group membership row (internal level).
type GroupMember struct {
	Email            string
	Role             string
	Type             string
	Status           string
	DeliverySettings string
}

// GroupUser is a member of a group, direct or through a nested group, by its
// Directory ID and member type.
type GroupUser struct {
	ID   string
	Type string
}

// PasswordPolicy is one tenant password policy read from the Policy API.
//
// The API returns a policy per org unit and per group, each carrying an org
// unit path, a group ID, a resource name, and a CEL query. None of those reach
// this type: the collector emits an aggregate of the policy values only, so the
// identifiers are dropped where they are read rather than filtered downstream.
type PasswordPolicy struct {
	MinimumLength              int
	MaximumLength              int
	AllowedStrength            string // "STRONG" or "WEAK"
	EnforceRequirementsAtLogin bool
	AllowReuse                 bool
	ExpirationDays             int // 0 means passwords never expire
}

// SessionPolicy is one session controls policy from the Policy API.
type SessionPolicy struct {
	WebSessionSeconds float64 // the web session length, always above 0
}

// LessSecureAppsPolicy is one less secure apps policy from the Policy API.
type LessSecureAppsPolicy struct {
	Allowed bool // users can reach apps that use less secure sign-in
}

// FactorPolicy is one policy from the Policy API that sets the 2-Step
// Verification methods users may sign in with. OrgUnit and Group are the
// policy's targets, such as orgUnits/03ph8a2z1 and groups/01x0gk37, and
// SortOrder ranks it: of the policies that apply to a user, the one with the
// greatest sort order is in force. The collector uses the targets only to
// place users and never writes them. FactorSet is one of the FactorSet
// values.
type FactorPolicy struct {
	OrgUnit   string
	Group     string
	SortOrder float64
	FactorSet string
}

// The sets of 2-Step Verification methods a FactorPolicy allows. Only
// FactorSetPasskeyOnly leaves out every method a user types or receives.
const (
	FactorSetAll                            = "ALL"
	FactorSetNoTelephony                    = "NO_TELEPHONY"
	FactorSetPasskeyOnly                    = "PASSKEY_ONLY"
	FactorSetPasskeyPlusSecurityCode        = "PASSKEY_PLUS_SECURITY_CODE"
	FactorSetPasskeyPlusIPBoundSecurityCode = "PASSKEY_PLUS_IP_BOUND_SECURITY_CODE"
)

// Client defines the Google Workspace operations needed by the collector.
type Client interface {
	SignIn(ctx context.Context) error
	GetCustomer(ctx context.Context, customerKey string) (Customer, error)
	GetCustomerUsageReport(ctx context.Context, customerID, date string) (CustomerUsageReport, error)
	GetUserUsageReport(ctx context.Context, customerID, userKey, date string) (UserUsageReport, error)
	ListUsers(ctx context.Context, customerKey string, callback func([]User) error) error
	ListRoles(ctx context.Context, customerID string, callback func([]Role) error) error
	ListRoleAssignments(ctx context.Context, customerID string, callback func([]RoleAssignment) error) error
	ListUserRoleAssignments(ctx context.Context, customerID, userKey string, callback func([]RoleAssignment) error) error
	ListGroups(ctx context.Context, customerID string, callback func([]Group) error) error
	GetGroupSettings(ctx context.Context, groupEmail string) (GroupSettings, error)
	ListGroupMembers(ctx context.Context, groupEmail string, callback func([]GroupMember) error) error
	ListGroupUsers(ctx context.Context, groupID string, callback func([]GroupUser) error) error
	ListOrgUnits(ctx context.Context, customerID string) ([]OrgUnit, error)
	ListMobileDevices(ctx context.Context, customerID string, callback func([]Device) error) error
	ListChromeOSDevices(ctx context.Context, customerID string, callback func([]Device) error) error
	ListActivities(ctx context.Context, customerID, applicationName string, eventNames []string, startTime time.Time, callback func([]AuditEvent) error) error
	ListSAMLProfiles(ctx context.Context, callback func([]SAMLProfile) error) error
	ListSSOAssignments(ctx context.Context, callback func([]SSOAssignment) error) error
	ListDomains(ctx context.Context, customerID string) ([]Domain, error)
	ListVaultMatters(ctx context.Context, callback func([]VaultMatter) error) error
	ListVaultHolds(ctx context.Context, matterID string, callback func([]VaultHold) error) error
	ListContextAwareAccessEvents(ctx context.Context, customerID string, startTime time.Time, callback func([]ContextAwareAccessEvent) error) error
	ListAccessPolicies(ctx context.Context, parent string, callback func([]AccessPolicy) error) error
	ListAccessLevels(ctx context.Context, policyName string, callback func([]AccessLevel) error) error
	ListPasswordPolicies(ctx context.Context, customerID string, callback func([]PasswordPolicy) error) error
	ListSessionPolicies(ctx context.Context, customerID string, callback func([]SessionPolicy) error) error
	ListLessSecureAppsPolicies(ctx context.Context, customerID string, callback func([]LessSecureAppsPolicy) error) error
	ListFactorPolicies(ctx context.Context, customerID string, callback func([]FactorPolicy) error) error
}
