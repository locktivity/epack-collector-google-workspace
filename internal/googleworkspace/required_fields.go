package googleworkspace

import (
	"bytes"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"strings"

	"github.com/locktivity/epack/componentsdk"
)

// parameterValue names the fields a Reports API parameter may carry its
// value in. Every parameter holds one of them.
const parameterValue = "value|multiValue|intValue|boolValue|multiIntValue|messageValue|multiMessageValue"

// requiredFields maps an operation to the fields its successful answers must
// hold, so a value the collector takes from one is never read from a
// default. Google's generated clients decode a missing boolean or number as
// false or 0, so the check reads the raw answer. Each field is a JSON pointer
// with "*" for each array index, as the collectortest field-faults check
// reports it. A field must be present, and not null, in every object its
// parent pattern matches; a parent the answer does not hold leaves the field
// unchecked, so an empty list passes. A last segment such as "a|b" is met by
// any one of the names holding a value that is not an empty list. A field
// Google leaves out to mean a value is not here; the collector reads its
// absence as that value.
var requiredFields = map[string][]string{
	OpUsersList: {
		"/users/*/suspended", "/users/*/archived", "/users/*/isAdmin", "/users/*/isDelegatedAdmin",
		"/users/*/isEnrolledIn2Sv", "/users/*/isEnforcedIn2Sv", "/users/*/lastLoginTime", "/users/*/orgUnitPath",
		"/users/*/agreedToTerms", "/users/*/ipWhitelisted", "/users/*/changePasswordAtNextLogin",
	},
	OpRolesList:           {"/items/*/roleId", "/items/*/rolePrivileges", "/items/*/rolePrivileges/*/privilegeName"},
	OpRoleAssignmentsList: {"/items/*/roleId", "/items/*/scopeType", "/items/*/expirationDetails/expireTime"},
	OpUserAssignmentsList: {"/items/*/roleId", "/items/*/scopeType", "/items/*/expirationDetails/expireTime"},
	OpGroupsList:          {"/groups/*/adminCreated", "/groups/*/directMembersCount"},
	OpOrgUnitsList:        {"/organizationUnits/*/orgUnitPath"},
	OpDomainsList:         {"/domains/*/isPrimary", "/domains/*/verified"},
	OpChromeOSDevicesList: {"/chromeosdevices/*/status"},
	OpUsageReportGet:      {"/usageReports/*/parameters/*/intValue"},
	OpUserUsageReportGet:  {"/usageReports/*/parameters/*/intValue"},
	OpActivitiesList: {
		"/items/*/events/*/name", "/items/*/events/*/parameters/*/name",
		"/items/*/events/*/parameters/*/" + parameterValue,
	},
	OpAccessEventsList: {
		"/items/*/events/*/name", "/items/*/events/*/parameters/*/name",
		"/items/*/events/*/parameters/*/" + parameterValue,
	},
	OpSSOAssignmentsList: {"/inboundSsoAssignments/*/ssoMode"},
	OpPoliciesList:       {"/policies/*/setting/value"},
}

// RequiredFields returns a copy of requiredFields, for tests.
func RequiredFields() map[string][]string { return maps.Clone(requiredFields) }

// missingField returns the first of fields that body does not hold, or "".
// A body that is not JSON holds every field: the client's own decoding
// reports it.
func missingField(body []byte, fields []string) string {
	var doc any
	if json.Unmarshal(body, &doc) != nil {
		return ""
	}
	for _, f := range fields {
		if !jsonHolds(doc, strings.Split(strings.TrimPrefix(f, "/"), "/")) {
			return f
		}
	}
	return ""
}

// jsonHolds reports whether every object the pattern's parent matches has
// its last key, not null.
func jsonHolds(doc any, segs []string) bool {
	if len(segs) == 1 {
		obj, ok := doc.(map[string]any)
		if !ok {
			return true
		}
		alternatives := strings.Split(segs[0], "|")
		for _, name := range alternatives {
			v, ok := obj[name]
			if !ok || v == nil {
				continue
			}
			if list, isList := v.([]any); isList && len(list) == 0 && len(alternatives) > 1 {
				continue
			}
			return true
		}
		return false
	}
	switch node := doc.(type) {
	case []any:
		if segs[0] != "*" {
			return true
		}
		for _, item := range node {
			if !jsonHolds(item, segs[1:]) {
				return false
			}
		}
		return true
	case map[string]any:
		child, ok := node[segs[0]]
		if !ok || child == nil {
			return true
		}
		return jsonHolds(child, segs[1:])
	}
	return true
}

// requireFields fails a successful answer that lacks a field requiredFields
// lists for its operation, as a response the collector cannot read, so the
// values it feeds are left out with a gap that names the call. It sits on
// the SDK's transport, which has recorded the call by the time it reads the
// answer.
type requireFields struct {
	next http.RoundTripper
}

func (t requireFields) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.next.RoundTrip(req)
	if err != nil || resp.StatusCode < 200 || resp.StatusCode >= 300 || resp.Body == nil {
		return resp, err
	}
	op, ok := componentsdk.OperationOf(req.Context())
	if !ok {
		return resp, nil
	}
	fields, ok := requiredFields[op.Name]
	if !ok {
		return resp, nil
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		return nil, componentsdk.ResponseError(resp, err)
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	if f := missingField(body, fields); f != "" {
		// The path is spaced out so it reads as words: the kit takes a long
		// unbroken run of letters in an error for a secret and redacts it.
		path := strings.ReplaceAll(strings.Join(strings.Split(strings.TrimPrefix(f, "/"), "/"), " / "), "|", " or ")
		return nil, componentsdk.ResponseError(resp, invalidResponse("%s: the response has no %s", op.Name, path))
	}
	return resp, nil
}
