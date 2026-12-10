package googleworkspace

import (
	"context"
	"fmt"

	"google.golang.org/api/googleapi"
)

// ListOrgUnits lists all organizational units for the customer. The orgunits
// list endpoint is not paginated; it returns the full hierarchy in one call.
func (c *APIClient) ListOrgUnits(ctx context.Context, customerID string) ([]OrgUnit, error) {
	resp, err := c.dirOrgUnits.Orgunits.List(customerID).
		Type("all").
		Fields(googleapi.Field("kind,organizationUnits(orgUnitId,parentOrgUnitId,orgUnitPath,parentOrgUnitPath,name,description,blockInheritance)")).
		Context(named(ctx, OpOrgUnitsList)).
		Do()
	if err != nil {
		return nil, fmt.Errorf("listing org units: %w", apiError(OpOrgUnitsList, err))
	}
	if resp.Kind == "" {
		return nil, invalidResponse("org units response has no kind")
	}

	out := make([]OrgUnit, 0, len(resp.OrganizationUnits))
	for _, ou := range resp.OrganizationUnits {
		if ou == nil {
			continue
		}
		out = append(out, OrgUnit{
			ID:               ou.OrgUnitId,
			ParentID:         ou.ParentOrgUnitId,
			Path:             ou.OrgUnitPath,
			ParentPath:       ou.ParentOrgUnitPath,
			Name:             ou.Name,
			Description:      ou.Description,
			BlockInheritance: ou.BlockInheritance,
		})
	}
	return out, nil
}
