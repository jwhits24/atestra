// Private DNS so machines on the virtual network (or peered/VPN networks linked to this zone) resolve the console.
param zoneName string
param staticIp string
param vnetId string

resource dns 'Microsoft.Network/privateDnsZones@2024-06-01' = {
  name: zoneName
  location: 'global'
}

resource link 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2024-06-01' = {
  parent: dns
  name: 'console-vnet'
  location: 'global'
  properties: { virtualNetwork: { id: vnetId }, registrationEnabled: false }
}

resource wildcard 'Microsoft.Network/privateDnsZones/A@2024-06-01' = {
  parent: dns
  name: '*'
  properties: { ttl: 300, aRecords: [{ ipv4Address: staticIp }] }
}
