// Atestra admin console, self-hosted in your Azure subscription.
// Container Apps on a private virtual network with built-in Entra ID sign-in (MFA through your
// Conditional Access), a write-once Blob container for machine backups (and a separate one only the console writes), and a non-exportable
// Key Vault key that signs organisation policy. No passwords or keys live in the console.
//
//   az deployment group create -g atestra -f main.bicep -p admins=you@example.com entraClientId=... entraClientSecret=...

@description('Region for every resource.')
param location string = resourceGroup().location

@description('Short prefix for resource names (letters and digits).')
@maxLength(10)
param prefix string = 'atestra'

@description('Emails (or @domain) that may publish policy and approve keys, comma-separated.')
param admins string

@description('Emails (or @domain) with read-only access and evidence export, comma-separated.')
param auditors string = ''

@description('Application (client) ID of the Entra app registration used for sign-in (see the README).')
param entraClientId string

@description('Client secret of that app registration.')
@secure()
param entraClientSecret string

@description('Entra tenant for sign-in.')
param entraTenantId string = tenant().tenantId

@description('Days every backup is write-once. At least six months.')
@minValue(183)
param retentionDays int = 190

@description('Console container image.')
param image string = 'ghcr.io/jwhits24/atestra-console:0.1.0'

@description('Address space for the new virtual network that holds the console.')
param vnetAddressPrefix string = '10.42.0.0/16'

@description('Form-protection secret; generated for you.')
@secure()
param sessionSecret string = newGuid()

var suffix = uniqueString(resourceGroup().id)
var backupsContainerName = 'backups'
var consoleContainerName = 'console'

// ---------------------------------------------------------------- network

resource vnet 'Microsoft.Network/virtualNetworks@2024-05-01' = {
  name: '${prefix}-vnet'
  location: location
  properties: {
    addressSpace: { addressPrefixes: [vnetAddressPrefix] }
    subnets: [
      {
        name: 'console'
        properties: {
          addressPrefix: cidrSubnet(vnetAddressPrefix, 23, 0)
          delegations: [{ name: 'apps', properties: { serviceName: 'Microsoft.App/environments' } }]
        }
      }
    ]
  }
}

// ---------------------------------------------------------------- identity

resource consoleIdentity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: '${prefix}-console'
  location: location
}

// ---------------------------------------------------------------- storage

resource storage 'Microsoft.Storage/storageAccounts@2023-05-01' = {
  name: take('${prefix}logs${suffix}', 24)
  location: location
  sku: { name: 'Standard_ZRS' }
  kind: 'StorageV2'
  properties: {
    minimumTlsVersion: 'TLS1_2'
    supportsHttpsTrafficOnly: true
    allowBlobPublicAccess: false
    allowSharedKeyAccess: true // machines upload with a create-and-write-only container SAS
  }
}

resource blobService 'Microsoft.Storage/storageAccounts/blobServices@2023-05-01' = {
  parent: storage
  name: 'default'
  properties: {
    deleteRetentionPolicy: { enabled: true, days: 30 }
    containerDeleteRetentionPolicy: { enabled: true, days: 30 }
  }
}

// Machines upload here with a SAS for this container only.
resource backups 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' = {
  parent: blobService
  name: backupsContainerName
  properties: { publicAccess: 'None' }
}

resource backupsImmutability 'Microsoft.Storage/storageAccounts/blobServices/containers/immutabilityPolicies@2023-05-01' = {
  parent: backups
  name: 'default'
  properties: {
    immutabilityPeriodSinceCreationInDays: retentionDays
    allowProtectedAppendWrites: false
  }
}

// Only the console writes here: published policies, key approvals, admin activity.
resource consoleRecords 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' = {
  parent: blobService
  name: consoleContainerName
  properties: { publicAccess: 'None' }
}

resource consoleImmutability 'Microsoft.Storage/storageAccounts/blobServices/containers/immutabilityPolicies@2023-05-01' = {
  parent: consoleRecords
  name: 'default'
  properties: {
    immutabilityPeriodSinceCreationInDays: retentionDays
    allowProtectedAppendWrites: false
  }
}

// The console reads backups only.
resource consoleReadsBackups 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: backups
  name: guid(backups.id, consoleIdentity.id, 'blob-reader')
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '2a2b9908-6ea1-4ae2-8e65-a410df84e7d1') // Storage Blob Data Reader
    principalId: consoleIdentity.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

// In its own container the console can read and create, never delete.
var blobs = 'Microsoft.Storage/storageAccounts/blobServices/containers/blobs'
resource consoleWritesRecords 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: consoleRecords
  name: guid(consoleRecords.id, consoleIdentity.id, 'blob-contributor-no-delete')
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', 'ba92f5b4-2d11-453d-a403-e96b0029c9fe') // Storage Blob Data Contributor
    principalId: consoleIdentity.properties.principalId
    principalType: 'ServicePrincipal'
    conditionVersion: '2.0'
    condition: '(!(ActionMatches{\'${blobs}/delete\'}))'
  }
}

// ---------------------------------------------------------------- policy signing key

resource vault 'Microsoft.KeyVault/vaults@2023-07-01' = {
  name: take('${prefix}-kv-${suffix}', 24)
  location: location
  properties: {
    tenantId: tenant().tenantId
    sku: { family: 'A', name: 'standard' }
    enableRbacAuthorization: true
    enableSoftDelete: true
    softDeleteRetentionInDays: 90
    enablePurgeProtection: true
  }
}

resource signingKey 'Microsoft.KeyVault/vaults/keys@2023-07-01' = {
  parent: vault
  name: 'policy-signing'
  properties: {
    kty: 'EC'
    curveName: 'P-256'
    keyOps: ['sign', 'verify']
    attributes: { exportable: false }
  }
}

resource consoleKeyRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: signingKey
  name: guid(signingKey.id, consoleIdentity.id, 'crypto-user')
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '12338af0-0e69-4776-bea7-57ae8d297424') // Key Vault Crypto User
    principalId: consoleIdentity.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

// ---------------------------------------------------------------- console

resource logs 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: '${prefix}-logs'
  location: location
  properties: { sku: { name: 'PerGB2018' }, retentionInDays: 90 }
}

resource env 'Microsoft.App/managedEnvironments@2024-03-01' = {
  name: '${prefix}-env'
  location: location
  properties: {
    vnetConfiguration: {
      internal: true
      infrastructureSubnetId: vnet.properties.subnets[0].id
    }
    workloadProfiles: [{ name: 'Consumption', workloadProfileType: 'Consumption' }]
    appLogsConfiguration: {
      destination: 'log-analytics'
      logAnalyticsConfiguration: {
        customerId: logs.properties.customerId
        sharedKey: logs.listKeys().primarySharedKey
      }
    }
  }
}

module dns 'dns.bicep' = {
  name: 'console-dns'
  params: {
    zoneName: env.properties.defaultDomain
    staticIp: env.properties.staticIp
    vnetId: vnet.id
  }
}

resource app 'Microsoft.App/containerApps@2024-03-01' = {
  name: '${prefix}-console'
  location: location
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: { '${consoleIdentity.id}': {} }
  }
  properties: {
    managedEnvironmentId: env.id
    workloadProfileName: 'Consumption'
    configuration: {
      ingress: {
        external: true // reachable from the virtual network only, because the environment is internal
        targetPort: 8080
        allowInsecure: false
      }
      secrets: [
        { name: 'entra-client-secret', value: entraClientSecret }
        { name: 'session-secret', value: sessionSecret }
      ]
    }
    template: {
      containers: [
        {
          name: 'console'
          image: image
          resources: { cpu: json('0.5'), memory: '1Gi' }
          env: [
            { name: 'ATESTRA_AUTH', value: 'easyauth' }
            { name: 'ATESTRA_ADMINS', value: admins }
            { name: 'ATESTRA_AUDITORS', value: auditors }
            { name: 'ATESTRA_STORAGE', value: 'azure_blob' }
            { name: 'ATESTRA_AZURE_CONTAINER_URL', value: '${storage.properties.primaryEndpoints.blob}${backupsContainerName}' }
            { name: 'ATESTRA_CONSOLE_STORAGE', value: 'azure_blob' }
            { name: 'ATESTRA_CONSOLE_AZURE_CONTAINER_URL', value: '${storage.properties.primaryEndpoints.blob}${consoleContainerName}' }
            { name: 'ATESTRA_SIGNER', value: 'azure_keyvault' }
            { name: 'ATESTRA_KMS_KEY_ID', value: signingKey.properties.keyUriWithVersion }
            { name: 'AZURE_CLIENT_ID', value: consoleIdentity.properties.clientId }
            { name: 'ATESTRA_SESSION_SECRET', secretRef: 'session-secret' }
          ]
          probes: [
            { type: 'Liveness', httpGet: { path: '/healthz', port: 8080 } }
          ]
        }
      ]
      scale: { minReplicas: 1, maxReplicas: 2 }
    }
  }
  dependsOn: [consoleReadsBackups, consoleWritesRecords, consoleKeyRole]
}

resource auth 'Microsoft.App/containerApps/authConfigs@2024-03-01' = {
  parent: app
  name: 'current'
  properties: {
    platform: { enabled: true }
    globalValidation: {
      unauthenticatedClientAction: 'RedirectToLoginPage'
      redirectToProvider: 'azureactivedirectory'
      excludedPaths: ['/healthz']
    }
    identityProviders: {
      azureActiveDirectory: {
        enabled: true
        registration: {
          clientId: entraClientId
          clientSecretSettingName: 'entra-client-secret'
          openIdIssuer: '${environment().authentication.loginEndpoint}${entraTenantId}/v2.0'
        }
      }
    }
  }
}

output consoleUrl string = 'https://${app.properties.configuration.ingress.fqdn}'
output signInRedirectUri string = 'https://${app.properties.configuration.ingress.fqdn}/.auth/login/aad/callback'
output backupTarget string = '${storage.properties.primaryEndpoints.blob}${backupsContainerName}'
output storageAccount string = storage.name
output policySigningKey string = signingKey.properties.keyUriWithVersion
output vnetId string = vnet.id
