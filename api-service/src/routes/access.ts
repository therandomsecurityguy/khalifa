import type { Request, Response } from 'express';
import { CognitoDirectory, type DirectoryMember } from '../services/cognito-directory';
import { trustedEmailDomain } from '../middleware/auth';
import { Role, roleAssignments } from '../middleware/rbac';

// Per group, bounded: the page is a roster, not an export.
const MAX_MEMBERS_PER_GROUP = 100;

export interface AccessAssignment {
  group: string;
  role: Role;
  members: DirectoryMember[];
  membersTruncated: boolean;
}

// The RBAC assignment model as configured: the groups map to roles from the
// same table userRole() reads, and the domain is the policy isTrustedEmail
// enforces. Membership, when Cognito is wired, is a bounded read of the pool;
// a directory that cannot be read degrades to the model without members.
function model(): AccessAssignment[] {
  return roleAssignments().map((assignment) => ({
    ...assignment,
    members: [],
    membersTruncated: false,
  }));
}

export async function getAccess(_req: Request, res: Response): Promise<void> {
  const assignments = model();
  const poolId = process.env.COGNITO_USER_POOL_ID?.trim();
  if (!poolId) {
    res.json({
      assignments,
      defaultRole: Role.Viewer,
      domain: trustedEmailDomain(),
      membersUnavailable: true,
    });
    return;
  }
  try {
    const directory = new CognitoDirectory(poolId);
    const withMembers = await Promise.all(
      assignments.map(async (assignment) => {
        const { members, truncated } = await directory.listGroupMembers(
          assignment.group,
          MAX_MEMBERS_PER_GROUP
        );
        return { ...assignment, members, membersTruncated: truncated };
      })
    );
    res.json({
      assignments: withMembers,
      defaultRole: Role.Viewer,
      domain: trustedEmailDomain(),
      membersUnavailable: false,
    });
  } catch (error) {
    console.error('Access: member listing failed', error instanceof Error ? error.name : 'error');
    res.json({
      assignments,
      defaultRole: Role.Viewer,
      domain: trustedEmailDomain(),
      membersUnavailable: true,
    });
  }
}
