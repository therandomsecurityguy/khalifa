import {
  CognitoIdentityProviderClient,
  ListUsersInGroupCommand,
  type UserType,
} from '@aws-sdk/client-cognito-identity-provider';

// The deployment's group-to-role table lives in the middleware; this service
// lists a group's members for the admin-only access page. Read-only
// (cognito-idp:ListUsersInGroup), capped, and fail-soft at the route: a
// directory that cannot be read degrades to the group model without members.
export interface DirectoryMember {
  username: string;
  email: string | null;
  status: string;
  enabled: boolean;
}

export interface GroupMembers {
  members: DirectoryMember[];
  truncated: boolean;
}

// ListUsersInGroup returns at most 60 users per page.
const PAGE_SIZE = 60;

export function memberOf(user: UserType): DirectoryMember {
  const email = user.Attributes?.find((attribute) => attribute.Name === 'email');
  return {
    username: user.Username ?? '',
    email: email?.Value?.trim() || null,
    status: user.UserStatus ?? 'UNKNOWN',
    enabled: user.Enabled === true,
  };
}

export class CognitoDirectory {
  private client: CognitoIdentityProviderClient;

  constructor(
    private readonly userPoolId: string,
    client?: CognitoIdentityProviderClient
  ) {
    this.client =
      client ??
      new CognitoIdentityProviderClient({
        region: process.env.COGNITO_REGION || process.env.AWS_REGION || 'us-east-1',
      });
  }

  async listGroupMembers(group: string, cap: number): Promise<GroupMembers> {
    const members: DirectoryMember[] = [];
    let nextToken: string | undefined;
    do {
      const response = await this.client.send(
        new ListUsersInGroupCommand({
          UserPoolId: this.userPoolId,
          GroupName: group,
          Limit: PAGE_SIZE,
          NextToken: nextToken,
        })
      );
      for (const user of response.Users ?? []) members.push(memberOf(user));
      nextToken = response.NextToken;
      if (members.length >= cap) {
        return {
          members: members.slice(0, cap),
          truncated: members.length > cap || Boolean(nextToken),
        };
      }
    } while (nextToken);
    return { members, truncated: false };
  }
}
