# Atestra console on AWS

[atestra-console.yaml](atestra-console.yaml) is a CloudFormation template. It creates:

- **Console:** ECS Fargate service in your private subnets (no public IP), read-only root filesystem, non-root user.
- **Sign-in:** an *internal* Application Load Balancer (HTTPS only, TLS 1.3 policy) whose OIDC action signs people in through your identity provider. The console checks the load balancer's signed `x-amzn-oidc-data` token, including that it came from this load balancer.
- **Logs:** an S3 bucket with Object Lock (default retention 190 days, GOVERNANCE mode), versioning, encryption, public access blocked and TLS required.
- **Machines' credential:** an IAM user that can only add objects under `atestra/` (no key is created by the template).
- **Policy signing key:** a KMS ECC_NIST_P256 key. The console's task role can only `Sign` and read the public key.

## Before you start

- A VPC with two private subnets that have outbound internet through a NAT gateway (to reach your IdP, ghcr.io and AWS APIs). VPC endpoints for S3, KMS, ECR and Logs work too.
- An ACM certificate for the hostname you'll use, e.g. `atestra.internal.example.com`.
- An OIDC app in your IdP with redirect URI `https://HOSTNAME/oauth2/idpresponse`. Enforce MFA there.

  | IdP | Issuer | Endpoints |
  | :- | :- | :- |
  | Okta | `https://ORG.okta.com/oauth2/default` | from `ISSUER/.well-known/openid-configuration` |
  | Entra ID | `https://login.microsoftonline.com/TENANT/v2.0` | same |
  | Google | `https://accounts.google.com` | same |

## Deploy

```
aws cloudformation deploy --stack-name atestra-console --template-file atestra-console.yaml \
  --capabilities CAPABILITY_IAM --parameter-overrides \
  VpcId=vpc-... PrivateSubnetIds=subnet-a,subnet-b AllowedCidr=10.0.0.0/8 \
  CertificateArn=arn:aws:acm:... \
  OidcIssuer=https://ORG.okta.com/oauth2/default \
  OidcAuthorizationEndpoint=https://ORG.okta.com/oauth2/default/v1/authorize \
  OidcTokenEndpoint=https://ORG.okta.com/oauth2/default/v1/token \
  OidcUserInfoEndpoint=https://ORG.okta.com/oauth2/default/v1/userinfo \
  OidcClientId=... OidcClientSecret=... \
  Admins=security-lead@example.com Auditors=@example.com
```

Or upload the file in the CloudFormation console (Create stack, Upload a template file).

Then:

1. Point a private DNS record for your hostname at the `ConsoleLoadBalancerDns` output.
2. Create the machines' key: `aws iam create-access-key --user-name <MachineWriterUser output>`. Put it in Atestra's managed settings with `backup_type: s3`, `backup_target: <BackupBucket output>`, your region and `backup_object_lock_days: 190`.
3. Open `https://HOSTNAME` and follow [the steps after deploying](../README.md).

## Notes

- **COMPLIANCE mode** stops anyone, including the account root user, from deleting logs before retention ends. Switch to it once you're happy with the setup; it can't be undone for objects already written.
- The bucket and KMS key are kept if you delete the stack (`DeletionPolicy: Retain`).
- To run your own build of the image, push it to ECR and set the `Image` parameter.
