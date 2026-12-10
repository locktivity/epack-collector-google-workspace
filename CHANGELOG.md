# Changelog

## Unreleased

- `/passwords/policy`, `/sign_in/web_session_duration_max_minutes`, and `/sign_in/less_secure_apps_allowed`, with the normalized `/policy/session_lifetime_max_min`, now leave out each of Google's default policies that an admin policy for the same org unit overrides. Google returns its defaults (type `SYSTEM`, one for each kind of license) beside the admin's policy, and the admin's policy applies to every user in the org unit. A tenant whose root sets a minimum length of 12 is now reported with 12, not the defaults' 8. A default under an org unit or group no admin policy names still counts.
- A Policy API answer with a policy that has no type, or no org unit or group, now leaves those values out with `invalid_response`.

## v0.5.5

- The collector is built on epack v0.12.2.

