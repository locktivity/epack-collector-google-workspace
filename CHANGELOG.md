# Changelog

## v0.5.14

- An audit run lists who is in each group (`groups.inventory[].members`, with each member's role and type) and each managed device with its owner (`endpoint.inventory[]`). The members take one more call per 200 members of a group, with `admin.directory.group.member.readonly`, which audit already asks for. Through v0.5.13 only an internal run listed them.
- An audit run writes the conditions of each Context-Aware Access level (`ip_subnetworks`, `regions`, `required_access_levels`, `allowed_device_management_levels` and `allowed_encryption_statuses`) and whether an admin's role is limited to an org unit (`org_unit_scoped`). Through v0.5.13 only an internal run did.

## v0.5.13

- `user_security.mfa_user_count` is written from the audit level: the active users enrolled in 2-Step Verification, when their share is the one `mfa_coverage_pct` holds. When the usage report's passkey share is larger, it is left out with an `unsupported` gap. Through v0.5.12 it was left out with no gap.
- `user_security.phishing_resistant_user_count`, `locked_out_user_count`, `weak_password_user_count` and `password_policy_noncompliant_user_count` are written from the audit level when the usage report counts none, or as 0 when there are no active users. The report counts all accounts, suspended and archived ones too, so any other count is left out with an `unsupported` gap. Through v0.5.12 all four were left out with no gap.
- `app_security.authorized_third_party_apps_count` is written from the audit level, as the idp-posture schema places it. Through v0.5.12 it was written only at the internal level and was left out with no gap below it. The detailed artifact's `apps` block still appears only at the internal level.

## v0.5.12

- A usage report parameter without an `intValue` is read as 0, as it was through v0.5.10. v0.5.11 failed the whole usage report when one had none.

## v0.5.11

- The collector is built on epack v0.14.3. The test suite declares the checks it softens as waivers with a reason and an expiry date, and `make check` runs what CI runs.
- An answer without a field the collector reads fails that call with `invalid_response`, so the values it feeds are left out with a gap instead of read as false or 0. Each call lists the fields Google sends on every item, such as a user's admin, 2-Step Verification, suspended and archived flags, a group's member count, a domain's verified flag, a usage report parameter's count, and an audit event parameter's value. A field Google leaves out to mean a value, such as an empty list, a device policy left unset, or a role assignment with no expiry, is still read as that value, and the test suite gives the reason for each one.
- A users list, admin roles list, or domains list with no entries fails its read with `invalid_response`, since each always lists the signed-in admin, Google's system roles, or the primary domain.
- A password policy without a minimum or maximum length, or any Policy API policy with no setting value, fails the read with `invalid_response`. Through v0.5.10 a policy with no setting value was skipped.
- An access level that is neither basic nor custom, a basic access level with no conditions, and a Vault hold that covers neither accounts nor an org unit each fail their read with `invalid_response`.
- A `GOOGLE_SERVICE_ACCOUNT_JSON` that holds no service account key exits 3, an authentication error, as a key Google rejects does. Through v0.5.10 it exited 2, a config error.
- `endpoint.inventory[].encrypted` and `screen_lock_enforced` are null, with a gap, for a mobile device Google reports no encryption or password status for. Through v0.5.10 they were `false`.
- Each release attaches `epack-collector-google-workspace.manifest.json`, which the binary prints with `--describe`: every field the collector can write, with its label, summary, kind, topic and level, the vendor page that explains it where one does, and for each level the question it answers and the access it needs, from `docs/schema/levels.json`. The schema now gives every number and true-or-false value a kind and a topic, and most other fields too, with `context` for identifiers, timestamps and notes on the collection that no reviewer judges.

## v0.5.10

- The collector is built on Go 1.27.5.
- The collector is built with Go 1.27.5, which fixes GO-2026-7038 in encoding/json and GO-2026-7049, GO-2026-7051 and GO-2026-7052 in net/http.

## v0.5.9

- Builds with Go 1.26.12 and golang.org/x/net v0.64.0, which fix three net/http vulnerabilities (GO-2026-7049, GO-2026-7051, GO-2026-7052). v0.5.8 was tagged but never released, since govulncheck stopped it.

## v0.5.8

- The normalized `privileged_access.standing_privileged_users_present` and `standing_privileged_users_count` are now written for a tenant with admins. Before, they were left out with a `not_read` gap. The collector reads each role assignment's end time (`expirationDetails.expireTime`), and a privileged user has standing access when they hold a privileged role assignment with no end. A super admin with no Super Admin role assignment read counts as standing. A trust run now reads the admin roles whenever there is an admin, and each super admin's own role assignments, under `admin.directory.rolemanagement.readonly`.
- The normalized `privileged_access.privileged_phishing_resistant_pct` and `privileged_phishing_resistant_user_count` are now written. Before, they were left out with a `not_read` gap. A privileged user counts when their own usage report, on the customer usage report's date, has a passkey or a security key (`accounts:num_passkeys_enrolled`, `accounts:num_security_keys`). That is one new call, `reports.user_usage.get`, for each privileged user, under `admin.reports.usage.readonly`. The values are left out, as the privileged MFA values are, when a delegated admin is privileged and an SSO assignment sends any active user to a third-party SAML profile.
- The normalized `policy.phishing_resistant_required_for_privileged` is now written. Before, it was left out with a `not_read` gap. It is `false` when a privileged user is not enforced in 2SV, and otherwise `true` only when the Policy API's `security.two_step_verification_enforcement_factor` policies let every privileged user sign in only with a passkey (`PASSKEY_ONLY`). Each user's policy is the one with the greatest sort order among those for their org unit or one above it and for groups they are in. Placing users reads the org units (`admin.directory.orgunit.readonly`) and the policies' groups' members (`admin.directory.group.member.readonly`) when a policy names one. A policy for an org unit the collector cannot find leaves the value out with a `not_read` gap.

## v0.5.7

- The normalized `device_access.managed_device_required` is now left out with an `unsupported` gap when no Context-Aware Access denial in the lookback window cites device state. Before, it was left out with no gap. The value is still written only as `true`, since the audit logs record only denials and no API reports the access levels assigned to apps.

## v0.5.6

- `/passwords/policy`, `/sign_in/web_session_duration_max_minutes`, and `/sign_in/less_secure_apps_allowed`, with the normalized `/policy/session_lifetime_max_min`, now leave out each of Google's default policies that an admin policy for the same org unit overrides. Google returns its defaults (type `SYSTEM`, one for each kind of license) beside the admin's policy, and the admin's policy applies to every user in the org unit. A tenant whose root sets a minimum length of 12 is now reported with 12, not the defaults' 8. A default under an org unit or group no admin policy names still counts.
- A Policy API answer with a policy that has no type, or no org unit or group, now leaves those values out with `invalid_response`.
- The normalized MFA values (`user_security.mfa_coverage_pct`, `mfa_phishing_resistant_pct`, the `policy.mfa_required` values, and the privileged MFA values) are now left out only when an SSO assignment sends at least one active user to a third-party SAML profile. Before, any SAML assignment left them out, even one on an org unit with no users. The collector places users by org unit, following the org unit tree down to the nearest assignment, and by group membership, nested groups included. Whatever it cannot place counts as covered. The gap's detail now gives the count.
- When an SSO assignment names an org unit or a group, a run at any level reads the org units (`admin.directory.orgunit.readonly`) or the group's members (`admin.directory.group.member.readonly`). When that read fails, the MFA values are left out with the read's gap.

## v0.5.5

- The collector is built on epack v0.12.2.

