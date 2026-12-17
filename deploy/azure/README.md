# Atestra console on Azure

[main.bicep](main.bicep) (compiled to [azuredeploy.json](azuredeploy.json)) creates:

- **Console:** a Container App in an *internal* Container Apps environment on a new virtual network, with a private DNS zone so the network resolves it. It has no public address.
- **Sign-in:** Container Apps built-in authentication with Entra ID. Every request without a valid sign-in is sent to Entra; enforce MFA with Conditional Access. (Okta or Google work too as a custom OpenID Connect provider in the same settings.)
- **Logs:** a storage account (TLS 1.2+, no public access) with two containers under a time-based immutability policy (default 190 days): `backups`, where machines upload, and `console`, which only the console can write (published policies, key approvals, admin activity). Machines' credentials never reach the console's container.
- **Policy signing key:** a Key Vault (RBAC, purge protection) with a non-exportable EC P-256 key.
- **Console identity:** a user-assigned managed identity that can read `backups`, read and create (never delete) in `console`, and use the key only to sign.

## 1. Register the sign-in app

```
az ad app create --display-name "Atestra console" --sign-in-audience AzureADMyOrg
az ad app credential reset --id <appId> --display-name console --years 1   # note the password
```

## 2. Deploy

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2Fjwhits24%2Fatestra%2Fmain%2Fdeploy%2Fazure%2Fazuredeploy.json)

Or from a terminal:

```
az group create -n atestra -l westeurope
az deployment group create -g atestra -f main.bicep -p \
  admins=security-lead@example.com auditors=@example.com \
  entraClientId=<appId> entraClientSecret=<password>
```

## 3. Finish

1. Add the `signInRedirectUri` output as a web redirect URI on the app registration:
   `az ad app update --id <appId> --web-redirect-uris <signInRedirectUri>`
2. Reach the console from the virtual network: peer it with your hub or VPN network and link the private DNS zone there, or connect through Azure Bastion.
3. Create the machines' credential: a SAS for the `backups` container only, with **create** and **write** only, e.g.
   `az storage container generate-sas --account-name <storageAccount> -n backups --permissions cw --expiry 2027-12-31 --auth-mode key`
   Never issue a SAS for the `console` container or for the whole account.
   Put it in Atestra's managed settings with `backup_type: azure_blob` and `backup_target: <backupTarget output>`.
4. Open the `consoleUrl` output and follow [the steps after deploying](../README.md).

## Notes

- The immutability policy starts unlocked so you can adjust it. Lock it in the portal (container, Access policy) once you're happy; after that it can only be extended.
- Editing the template: change `main.bicep`, then `bicep build main.bicep --outfile azuredeploy.json`.
