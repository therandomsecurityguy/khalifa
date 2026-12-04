import type { Request, Response } from 'express';
import { trustedEmailDomain } from '../middleware/auth';
import { Role, roleAssignments } from '../middleware/rbac';

// The RBAC assignment model as configured: which Cognito groups map to which
// roles, the default a trusted sign-in gets, and the domain the deployment
// restricts sign-ins to. Config-derived like the fork's email allowlists — the
// Cognito console owns membership, so this is not a member list.
export function getAccess(_req: Request, res: Response): void {
  res.json({
    assignments: roleAssignments(),
    defaultRole: Role.Viewer,
    domain: trustedEmailDomain(),
  });
}
