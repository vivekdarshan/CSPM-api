"""The only AWS actions the platform uses. All of them are read-only.

This list is the single source for:
  * the IAM policy in the customer's CloudFormation template, and
  * the session policy sent with every AssumeRole call.

AWS gives a session only what BOTH policies allow. So if a customer attaches a
broader policy to the role, our sessions still can't do anything else.
"""

import json

SCAN_ACTIONS: tuple[str, ...] = (
    "cloudtrail:DescribeTrails",
    "cloudtrail:GetEventSelectors",
    "cloudtrail:GetTrailStatus",
    "ec2:DescribeInstances",
    "ec2:DescribeNetworkInterfaces",
    "ec2:DescribeRegions",
    "ec2:DescribeSecurityGroups",
    "ec2:DescribeVolumes",
    "ec2:GetManagedPrefixListEntries",
    "iam:GetAccessKeyLastUsed",
    "iam:GetLoginProfile",
    "iam:GetRole",
    "iam:ListAccessKeys",
    "iam:ListAttachedRolePolicies",
    "iam:ListAttachedUserPolicies",
    "iam:ListMFADevices",
    "iam:ListRolePolicies",
    "iam:ListRoles",
    "iam:ListUserPolicies",
    "iam:ListUsers",
    "organizations:DescribeEffectivePolicy",
    "organizations:DescribeOrganization",
    "rds:DescribeDBInstances",
    "s3:GetAccountPublicAccessBlock",
    "s3:GetBucketAcl",
    "s3:GetBucketLocation",
    "s3:GetBucketLogging",
    "s3:GetBucketOwnershipControls",
    "s3:GetBucketPolicyStatus",
    "s3:GetBucketPublicAccessBlock",
    "s3:GetBucketTagging",
    "s3:GetBucketVersioning",
    "s3:GetEncryptionConfiguration",
    "s3:ListAllMyBuckets",
)

ROLE_NAME = "VigilSecurityAudit"

_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": list(SCAN_ACTIONS), "Resource": "*"}],
}

# AWS limits session policies to 2,048 characters, so no extra whitespace
SESSION_POLICY = json.dumps(_POLICY, separators=(",", ":"))

PERMISSIONS_POLICY = json.dumps(_POLICY, indent=2)


def cloudformation_template() -> str:
    actions = "\n".join(f"                  - {action}" for action in SCAN_ACTIONS)
    return f"""\
AWSTemplateFormatVersion: '2010-09-09'
Description: >-
  Read-only IAM role that lets Vigil scan this account for security
  misconfigurations. It can only call the actions listed below. It cannot
  change anything or read the contents of your files or databases.

Parameters:
  TrustedAccountId:
    Type: String
    Description: AWS account ID that Vigil scans from (shown in the connect wizard).
    AllowedPattern: '^\\d{{12}}$'
    ConstraintDescription: Must be a 12-digit AWS account ID.
  ExternalId:
    Type: String
    Description: External ID shown in the connect wizard. It is unique to this connection.
    MinLength: 20
    MaxLength: 1224
  RoleName:
    Type: String
    Description: Name of the IAM role to create.
    Default: {ROLE_NAME}

Resources:
  VigilReadOnlyRole:
    Type: AWS::IAM::Role
    Properties:
      RoleName: !Ref RoleName
      Description: Read-only access for Vigil security posture scans
      MaxSessionDuration: 3600
      AssumeRolePolicyDocument:
        Version: '2012-10-17'
        Statement:
          - Effect: Allow
            Principal:
              AWS: !Sub 'arn:${{AWS::Partition}}:iam::${{TrustedAccountId}}:root'
            Action: sts:AssumeRole
            Condition:
              StringEquals:
                sts:ExternalId: !Ref ExternalId
      Policies:
        - PolicyName: VigilReadOnlyScan
          PolicyDocument:
            Version: '2012-10-17'
            Statement:
              - Effect: Allow
                Action:
{actions}
                Resource: '*'

Outputs:
  RoleArn:
    Description: Paste this ARN into the Vigil connect wizard.
    Value: !GetAtt VigilReadOnlyRole.Arn
"""
