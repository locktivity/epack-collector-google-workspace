# Changelog

## Unreleased

## v0.5.7

- The normalized `device_access.managed_device_required` is now left out with an `unsupported` gap when no Context-Aware Access denial in the lookback window cites device state. Before, it was left out with no gap. The value is still written only as `true`, since the audit logs record only denials and no API reports the access levels assigned to apps.

## v0.5.6

- `/passwords/policy`, `/sign_in/web_session_duration_max_minutes`, and `/sign_in/less_secure_apps_allowed`, with the normalized `/policy/session_lifetime_max_min`, now leave out each of Google's default policies that an admin policy for the same org unit overrides. Google returns its defaults (type `SYSTEM`, one for each kind of license) beside the admin's policy, and the admin's policy applies to every user in the org unit. A tenant whose root sets a minimum length of 12 is now reported with 12, not the defaults' 8. A default under an org unit or group no admin policy names still counts.
- A Policy API answer with a policy that has no type, or no org unit or group, now leaves those values out with `invalid_response`.
- The normalized MFA values (`user_security.mfa_coverage_pct`, `mfa_phishing_resistant_pct`, the `policy.mfa_required` values, and the privileged MFA values) are now left out only when an SSO assignment sends at least one active user to a third-party SAML profile. Before, any SAML assignment left them out, even one on an org unit with no users. The collector places users by org unit, following the org unit tree down to the nearest assignment, and by group membership, nested groups included. Whatever it cannot place counts as covered. The gap's detail now gives the count.
- When an SSO assignment names an org unit or a group, a run at any level reads the org units (`admin.directory.orgunit.readonly`) or the group's members (`admin.directory.group.member.readonly`). When that read fails, the MFA values are left out with the read's gap.

## v0.5.5

- The collector is built on epack v0.12.2.

