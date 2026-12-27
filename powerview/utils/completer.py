import os
import shlex

try:
    import gnureadline as readline
except ImportError:
    import readline

COMMANDS = {
    'Clear-Cache':[],
    'Login-As':['-Username','-Password','-Domain','-Hash'],
    'Get-Domain':['-Identity','-Properties', '-LDAPFilter','-SearchBase','-Server','-Select', '-Where', '-Count', '-NoWrap', '-TableView', '-Json', '-SortBy', '-OutFile', '-NoCache', '-NoVulnCheck', '-Raw'],
    'ConvertFrom-SID':['-ObjectSID','-Server', '-OutFile', '-NoCache'],
    'ConvertFrom-UACValue':['-Value','-TableView', '-Json','-NoWrap','-OutFile'],
    'Get-DomainController':['-Identity','-ResolveSIDs','-SearchBase','-LDAPFilter','-Properties','-Server','-Select', '-Where', '-Count', '-NoWrap', '-TableView', '-Json', '-SortBy', '-OutFile', '-NoCache', '-NoVulnCheck', '-Raw'],
    'Get-DomainDNSZone':['-Identity','-Legacy','-Forest','-Properties','-SearchBase','-Server','-Select','-Where', '-Count', '-NoWrap', '-TableView', '-Json', '-SortBy','-OutFile', '-NoCache', '-NoVulnCheck', '-Raw'],
    'Get-DomainDNSRecord':['-ZoneName','-Identity','-Legacy','-Forest','-RecordType','-Properties','-SearchBase','-Server','-Select','-Where', '-Count', '-NoWrap', '-TableView', '-Json', '-SortBy', '-OutFile', '-NoCache', '-NoVulnCheck', '-Raw'],
    'Get-DomainCA':['-Identity','-CheckAll','-SearchBase','-Properties','-Server','-Select','-Where', '-Count', '-NoWrap', '-TableView', '-Json', '-SortBy','-OutFile', '-NoCache', '-NoVulnCheck', '-Raw'],
    'Get-CA':['-Identity','-CheckAll','-SearchBase','-Properties','-Server','-Select', '-Where', '-Count', '-NoWrap', '-TableView', '-Json', '-SortBy', '-OutFile', '-NoCache', '-NoVulnCheck', '-Raw'],
    'Get-DomainSCCM':['-Identity','-CheckDatalib','-Properties','-LDAPFilter','-SearchBase','-Server','-Select','-Where','-Count','-NoWrap','-TableView', '-Json', '-SortBy','-OutFile', '-NoCache', '-NoVulnCheck', '-Raw'],
    'Get-SCCM':['-Identity','-CheckDatalib','-Properties','-LDAPFilter','-SearchBase','-Server','-Select','-Where','-Count','-NoWrap','-TableView', '-Json', '-SortBy','-OutFile', '-NoCache', '-NoVulnCheck', '-Raw'],
    'Get-DomainGMSA':['-Identity','-Properties','-LDAPFilter','-SearchBase','-Server','-Select','-Where','-Count','-NoWrap','-TableView', '-Json', '-SortBy','-OutFile', '-NoCache', '-NoVulnCheck', '-Raw'],
    'Get-GMSA':['-Identity','-Properties','-LDAPFilter','-SearchBase','-Server','-Select','-Where','-Count','-NoWrap','-TableView', '-Json', '-SortBy','-OutFile', '-NoCache', '-NoVulnCheck', '-Raw'],
    'Get-DomainDMSA':['-Identity','-Properties','-LDAPFilter','-SearchBase','-Server','-Select','-Where','-Count','-NoWrap','-TableView', '-Json', '-SortBy','-OutFile', '-NoCache', '-NoVulnCheck', '-Raw'],
    'Get-DMSA':['-Identity','-Properties','-LDAPFilter','-SearchBase','-Server','-Select','-Where','-Count','-NoWrap','-TableView', '-Json', '-SortBy','-OutFile', '-NoCache', '-NoVulnCheck', '-Raw'],
    'Get-DomainRBCD':['-Identity','-LDAPFilter','-SearchBase','-Server','-Select','-Where','-Count','-NoWrap','-TableView', '-Json', '-SortBy','-OutFile', '-NoCache', '-NoVulnCheck', '-Raw'],
    'Get-RBCD':['-Identity','-LDAPFilter','-SearchBase','-Server','-Select','-Where','-Count','-NoWrap','-TableView', '-Json', '-SortBy','-OutFile', '-NoCache', '-NoVulnCheck', '-Raw'],
    'Get-DomainWDS':['-Identity','-Properties','-LDAPFilter','-SearchBase','-Server','-Select','-Where','-Count','-NoWrap','-TableView', '-Json', '-SortBy','-OutFile', '-NoCache', '-NoVulnCheck', '-Raw'],
    'Get-WDS':['-Identity','-Properties','-LDAPFilter','-SearchBase','-Server','-Select','-Where','-Count','-NoWrap','-TableView', '-Json', '-SortBy','-OutFile', '-NoCache', '-NoVulnCheck', '-Raw'],
    'Get-DomainCATemplate':['-Identity','-Vulnerable','-Enabled','-ResolveSIDs','-Properties', '-NoCache', '-NoVulnCheck','-SearchBase','-Server','-Select','-Where', '-TableView', '-Json', '-SortBy', '-Count', '-NoWrap', '-OutFile', '-Raw'],
    'Get-CATemplate':['-Identity','-Vulnerable','-Enabled','-ResolveSIDs','-Properties', '-NoCache', '-NoVulnCheck','-SearchBase','-Server','-Select', '-Where', '-TableView', '-Json', '-SortBy', '-Count', '-NoWrap', '-OutFile', '-Raw'],
    'Add-DomainCATemplate':['-DisplayName','-Name','-Duplicate','-Server','-NoWrap'],
    'Add-CATemplate':['-DisplayName','-Name','-Duplicate','-Server','-NoWrap'],
    'Add-NetService':['-Computer','-Name','-DisplayName','-Path','-Password','-ServiceType','-StartType','-DelayedStart','-ErrorControl','-ServiceStartName'],
    'Get-DomainGPO':['-Identity','-Properties','-LDAPFilter','-SearchBase','-Server','-Select', '-Where', '-Count', '-NoWrap', '-TableView', '-Json', '-SortBy', '-OutFile', '-NoCache', '-NoVulnCheck', '-Raw'],
    'Get-DomainGPOLocalGroup':['-Identity','-LDAPFilter','-Server','-Select', '-Where', '-Count', '-NoWrap', '-TableView', '-Json', '-SortBy', '-OutFile'],
    'Get-GPOLocalGroup':['-Identity','-LDAPFilter','-Server','-Select', '-Where', '-Count', '-NoWrap', '-TableView', '-Json', '-SortBy', '-OutFile'],
    'Get-DomainGPOSettings':['-Identity','-Properties','-Server','-Select', '-Where', '-Count', '-NoWrap', '-TableView', '-Json', '-SortBy', '-OutFile', '-NoCache', '-NoVulnCheck', '-Raw'],
    'Get-GPOSettings':['-Identity','-Properties','-Server','-Select', '-Where', '-Count', '-NoWrap', '-TableView', '-Json', '-SortBy', '-OutFile', '-NoCache', '-NoVulnCheck', '-Raw'],
    'Get-DomainOU':['-Identity','-Properties','-SearchBase','-LDAPFilter','-Server','-Select','-GPLink', '-Writable', '-ResolveGPLink', '-Where', '-Count', '-NoWrap', '-TableView', '-Json', '-SortBy', '-OutFile', '-NoCache', '-NoVulnCheck', '-Raw'],
    'Get-DomainGroup':['-Identity','-Properties','-LDAPFilter','-SearchBase','-MemberIdentity','-AdminCount','-Server','-Select', '-Where', '-Count', '-NoWrap', '-TableView', '-Json', '-SortBy','-OutFile', '-NoCache', '-NoVulnCheck', '-Raw'],
    'Get-DomainGroupMember':['-Identity','-LDAPFilter','-Server','-Select', '-Where', '-Count', '-NoWrap', '-TableView', '-Json', '-SortBy', '-OutFile', '-NoCache', '-NoVulnCheck', '-Raw'],
    'Get-DomainForeignGroupMember':['-LDAPFilter','-Server','-Select', '-Where', '-Count', '-NoWrap', '-TableView', '-Json', '-SortBy', '-OutFile'],
    'Find-ForeignGroup':['-LDAPFilter','-Server','-Select', '-Where', '-Count', '-NoWrap', '-TableView', '-Json', '-SortBy', '-OutFile'],
    'Get-DomainForeignUser':['-LDAPFilter','-Server','-Select', '-Where', '-Count', '-NoWrap', '-TableView', '-Json', '-SortBy', '-OutFile'],
    'Find-ForeignUser':['-LDAPFilter','-Server','-Select', '-Where', '-Count', '-NoWrap', '-TableView', '-Json', '-SortBy', '-OutFile'],
    'Find-InterestingDomainAcl':['-LDAPFilter','-SearchBase','-Server','-RightsFilter','-IncludeBroadTrustees','-Tombstone','-ResolveGUIDs','-Select', '-Where', '-Count', '-NoWrap', '-TableView', '-Json', '-OutFile', '-NoCache', '-NoVulnCheck', '-Raw'],
    'Invoke-ACLScanner':['-LDAPFilter','-SearchBase','-Server','-RightsFilter','-IncludeBroadTrustees','-Tombstone','-ResolveGUIDs','-Select', '-Where', '-Count', '-NoWrap', '-TableView', '-Json', '-OutFile', '-NoCache', '-NoVulnCheck', '-Raw'],
    'Get-DomainTrust':['-Identity','-LDAPFilter','-Properties','-SearchBase','-Server','-Select', '-Where', '-Count', '-NoWrap', '-TableView', '-Json', '-SortBy', '-OutFile', '-NoCache', '-NoVulnCheck', '-Raw'],
    'Get-DomainTrustMapping':['-Server','-Select', '-Where', '-Count', '-NoWrap', '-TableView', '-Json', '-SortBy', '-OutFile', '-NoCache', '-NoVulnCheck', '-Raw', '-NoRecurse'],
    'Get-DomainTrustKey':['-Identity','-Properties','-SearchBase','-Server','-Select', '-Where', '-Count', '-NoWrap', '-TableView', '-Json', '-SortBy', '-OutFile', '-NoCache', '-NoVulnCheck', '-Raw'],
    'Get-TrustKey':['-Identity','-Properties','-SearchBase','-Server','-Select', '-Where', '-Count', '-NoWrap', '-TableView', '-Json', '-SortBy', '-OutFile', '-NoCache', '-NoVulnCheck', '-Raw'],
    'Get-DomainUser':['-Identity','-Properties','-LDAPFilter','-SearchBase','-Server','-Select','-Enabled','-Disabled','-RBCD', '-ShadowCred', '-Unconstrained','-PassNotRequired','-PreAuthNotRequired','-AllowDelegation','-DisallowDelegation','-AdminCount','-LockedOut','-PassExpired','-TrustedToAuth','-SPN','-MemberOf','-Department','-Where', '-Count', '-NoWrap', '-TableView', '-Json', '-SortBy', '-OutFile', '-NoCache', '-NoVulnCheck', '-Raw'],
    'Get-LocalUser':['-Computer','-ComputerName', '-Identity', '-Select', '-Server', '-Count', '-NoWrap', '-OutFile', '-TableView', '-Json', '-SortBy'],
    'Get-NamedPipes':['-Name','-Computer','-ComputerName', '-Timeout', '-MaxThreads', '-Server', '-Count', '-NoWrap', '-TableView', '-Json', '-OutFile'],
    'Get-NetShare':['-Computer','-ComputerName','-TableView', '-Json','-Server', '-Count', '-NoWrap', '-OutFile'],
    'Get-NetSession':['-Computer','-ComputerName','-Username','-Password','-Hash','-Server', '-Count', '-NoWrap', '-OutFile', '-TableView', '-Json', '-SortBy'],
    'Get-NetTerminalSession':['-Computer','-ComputerName','-Username','-Password','-Hash','-Server', '-Count', '-NoWrap', '-OutFile', '-TableView', '-Json', '-SortBy'],
    'qwinsta':['-Computer','-ComputerName','-Username','-Password','-Hash','-Server', '-Count', '-NoWrap', '-OutFile', '-TableView', '-Json', '-SortBy'],
    'Remove-NetTerminalSession':['-Computer','-ComputerName','-SessionId','-Username','-Password','-Hash','-Server', '-Count', '-NoWrap', '-OutFile', '-TableView'],
    'Get-NetProcess':['-Computer','-ComputerName','-Pid','-Name','-Username','-Password','-Hash','-Server', '-Count', '-NoWrap', '-OutFile', '-TableView', '-Json', '-SortBy'],
    'tasklist':['-Computer','-ComputerName','-Pid','-Name','-Username','-Password','-Hash','-Server', '-Count', '-NoWrap', '-OutFile', '-TableView', '-Json', '-SortBy'],
    'Stop-NetProcess':['-Computer','-ComputerName','-Pid','-Name','-Username','-Password','-Hash','-Server', '-Count', '-NoWrap', '-OutFile', '-TableView'],
    'taskkill':['-Computer','-ComputerName','-Pid','-Name','-Username','-Password','-Hash','-Server', '-Count', '-NoWrap', '-OutFile', '-TableView'],
    'Get-NetComputerInfo':['-Computer','-ComputerName','-Username','-Password','-Hash','-Server', '-Count', '-NoWrap', '-OutFile', '-TableView', '-Json', '-SortBy'],
    'Get-NetLoggedOn':['-Computer','-ComputerName','-Username','-Password','-Hash','-Server', '-Count', '-NoWrap', '-OutFile', '-TableView', '-Json', '-SortBy'],
    'Get-EventLog':['-Computer','-ComputerName','-Channel','-EventId','-LogonType','-TargetUser','-MaxEvents','-NewestFirst','-Export','-Raw','-Username','-Password','-Hash','-Server','-Count','-NoWrap','-TableView', '-Json','-SortBy','-OutFile'],
    'Get-EventLogChannel':['-Computer','-ComputerName','-Username','-Password','-Hash','-Server','-Count','-NoWrap','-TableView', '-Json','-SortBy','-OutFile'],
    'Get-EventLogPublisher':['-Computer','-ComputerName','-Username','-Password','-Hash','-Server','-Count','-NoWrap','-TableView', '-Json','-SortBy','-OutFile'],
    'Get-RegLoggedOn':['-Computer','-ComputerName','-Server', '-Count', '-NoWrap', '-OutFile', '-TableView', '-Json', '-SortBy'],
    'Get-NetService':['-Name','-Computer','-ComputerName','-IsRunning','-IsStopped','-Server', '-Count', '-NoWrap', '-OutFile', '-TableView', '-Json', '-SortBy'],
    'Find-LocalAdminAccess':['-Computer','-ComputerName','-Username','-Password','-Hash','-NoResolve','-Server', '-Count', '-NoWrap', '-OutFile', '-TableView', '-Json', '-NoCache'],
    'Invoke-ASREPRoast':['-Identity', '-SearchBase', '-NoCache', '-Server', '-Select', '-Count', '-NoWrap', '-OutFile', '-TableView', '-Json', '-SortBy'],
    'Invoke-Kerberoast':['-Identity', '-Opsec','-LDAPFilter','-Server', '-Select', '-Where', '-Count', '-NoWrap', '-OutFile', '-TableView', '-Json', '-SortBy', '-NoCache'],
    'Invoke-PrinterBug':['-Target', '-Listener', '-Server', '-OutFile', '-TableView', '-Json', '-Select', '-Where', '-SortBy', '-Count', '-NoWrap'],
    'Invoke-DFSCoerce':['-Target', '-Listener', '-Server', '-OutFile', '-TableView', '-Json', '-Select', '-Where', '-SortBy', '-Count', '-NoWrap'],
    'Invoke-MessageBox':['-Computer','-ComputerName','-SessionId','-Title','-Message','-Username','-Password','-Hash','-Server', '-Count', '-NoWrap', '-OutFile', '-TableView'],
    'Invoke-BadSuccessor':['-DMSAName', '-PrincipalAllowed', '-TargetIdentity', '-Force', '-BaseDN', '-Server','-NoCache', '-TableView', '-Json', '-NoWrap', '-OutFile', '-Count', '-NoDelete'],
    'Invoke-DMSASync':['-DMSAName', '-PrincipalAllowed', '-TargetIdentity', '-Force', '-BaseDN', '-Server','-NoCache', '-TableView', '-Json', '-NoWrap', '-OutFile', '-Count', '-NoDelete'],
    'Get-ExchangeServer':['-Identity','-Properties','-LDAPFilter','-SearchBase','-TableView', '-Json', '-SortBy','-Server','-Select','-Where','-Count','-NoWrap','-OutFile', '-NoCache', '-NoVulnCheck', '-Raw'],
    'Get-ExchangeMailbox':['-Identity','-Properties','-SearchBase','-TableView', '-Json', '-SortBy','-Server','-Select','-Where','-Count','-NoWrap','-OutFile', '-NoCache', '-NoVulnCheck', '-Raw'],
    'Get-ExchangeDatabase':['-Identity','-Properties','-SearchBase','-TableView', '-Json', '-SortBy','-Server','-Select','-Where','-Count','-NoWrap','-OutFile', '-NoCache', '-NoVulnCheck', '-Raw'],
    'Unlock-ADAccount':['-Identity','-SearchBase', '-Server', '-OutFile', '-NoCache'],
    'Enable-RDP':['-Computer', '-NoVerify', '-DisableRestrictedAdmin'],
    'Disable-RDP':['-Computer', '-NoVerify'],
    'Enable-ShadowRDP':['-Computer'],
    'Disable-ShadowRDP':['-Computer'],
    'Enable-ADAccount':['-Identity','-SearchBase', '-Server', '-OutFile', '-NoCache'],
    'Disable-ADAccount':['-Identity','-SearchBase', '-Server', '-OutFile', '-NoCache'],
    'Enable-EFSRPC':['-Computer', '-Port'],
    'Get-DomainObject':['-Identity','-Properties','-IncludeDeleted','-Deleted','-LDAPFilter','-SearchBase','-Server','-Select', '-Where', '-Count', '-NoWrap', '-NoCache', '-NoVulnCheck', '-TableView', '-Json', '-SortBy','-OutFile', '-Raw'],
    'Get-ADObject':['-Identity','-Properties','-IncludeDeleted','-Deleted','-LDAPFilter','-SearchBase','-Server','-Select', '-Where', '-Count', '-NoWrap', '-NoCache', '-NoVulnCheck', '-TableView', '-Json', '-SortBy', '-OutFile', '-Raw'],
    'Remove-NetSession':['-Computer','-TargetSession','-Username','-Password','-Hash','-Server', '-OutFile', '-Count'],
    'Remove-DomainObject':['-Identity','-SearchBase','-Server','-OutFile'],
    'Remove-ADObject':['-Identity','-SearchBase','-Server','-OutFile'],
    'Remove-NetService':['-Computer','-Name'],
    'Stop-Computer':['-Computer','-ComputerName','-Username','-Password','-Hash','-Server', '-NoWrap', '-OutFile', '-TableView'],
    'Shutdown-Computer':['-Computer','-ComputerName','-Username','-Password','-Hash','-Server', '-NoWrap', '-OutFile', '-TableView'],
    'Restart-Computer':['-Computer','-ComputerName','-Username','-Password','-Hash','-Server', '-NoWrap', '-OutFile', '-TableView'],
    'Reboot-Computer':['-Computer','-ComputerName','-Username','-Password','-Hash','-Server', '-NoWrap', '-OutFile', '-TableView'],
    'Logoff-Session':['-Computer','-ComputerName','-SessionId','-Username','-Password','-Hash','-Server', '-Count', '-NoWrap', '-OutFile', '-TableView'],
    'Get-DomainObjectOwner':['-Identity','-LDAPFilter','-SearchBase','-Server','-Select', '-Where', '-Count', '-NoWrap', '-TableView', '-Json', '-SortBy', '-OutFile', '-NoCache', '-NoVulnCheck', '-Raw'],
    'Get-ObjectOwner':['-Identity','-LDAPFilter','-SearchBase','-Server','-Select', '-Where', '-Count', '-NoWrap', '-TableView', '-Json', '-SortBy','-OutFile', '-NoCache', '-NoVulnCheck', '-Raw'],
    'Get-DomainObjectAcl':['-IncludeACEIdentity','-Identity','-LDAPFilter','-SearchBase','-Server','-SecurityIdentifier','-ResolveGUIDs','-Depth','-Select', '-Where', '-Count', '-NoWrap', '-TableView', '-Json', '-OutFile', '-NoCache', '-NoVulnCheck', '-Raw'],
    'Get-ObjectAcl':['-IncludeACEIdentity','-Identity','-LDAPFilter','-SearchBase','-Server','-ResolveGUIDs','-SecurityIdentifier','-Depth','-Select', '-Where', '-Count', '-NoWrap', '-TableView', '-Json', '-OutFile', '-NoCache', '-NoVulnCheck', '-Raw'],
    'Get-DomainComputer':['-Identity','-Properties','-ResolveSIDs','-LDAPFilter','-SearchBase','-Server','-Select','-Enabled','-Disabled','-Wks','-Srvs','-Obsolete','-Unconstrained','-TrustedToAuth', '-LAPS', '-BitLocker', '-RBCD', '-ShadowCred','-SPN','-GMSAPassword','-Pre2K','-Printers','-ExcludeDCs','-IncludeIP','-Where', '-Count', '-NoWrap', '-TableView', '-Json', '-SortBy', '-OutFile', '-NoCache', '-NoVulnCheck', '-Raw'],
    'Add-DomainComputer':['-ComputerName','-ComputerPass','-NoPassword','-BaseDN','-Server', '-OutFile'],
    'Add-DomainDMSA':['-Identity','-PrincipalsAllowedToRetrieveManagedPassword','-DNSHostName','-Hidden','-SupersededAccount','-BaseDN','-Server', '-NoWrap', '-OutFile'],
    'Add-DMSA':['-Identity','-PrincipalsAllowedToRetrieveManagedPassword','-DNSHostName','-Hidden','-SupersededAccount','-BaseDN','-Server', '-NoWrap', '-OutFile'],
    'Add-DomainGMSA':['-Identity','-PrincipalsAllowedToRetrieveManagedPassword','-DNSHostName','-BaseDN','-Server', '-NoWrap', '-OutFile'],
    'Add-GMSA':['-Identity','-PrincipalsAllowedToRetrieveManagedPassword','-DNSHostName','-BaseDN','-Server', '-NoWrap', '-OutFile'],
    'Add-DomainDNSRecord':['-ZoneName','-RecordName','-RecordAddress','-BaseDN','-Legacy','-Forest','-NoCache','-Server', '-OutFile'],
    'Add-ADComputer':['-ComputerName','-ComputerPass','-NoPassword','-BaseDN','-Server', '-OutFile'],
    'Add-DomainUser':['-UserName','-Password','-BaseDN','-Server', '-OutFile'],
    'Add-DomainGroup':['-Identity','-Method','-BaseDN','-Server', '-OutFile'],
    'Add-ADGroup':['-Identity','-Method','-BaseDN','-Server', '-OutFile'],
    'Add-ADUser':['-UserName','-Password','-BaseDN','-Server', '-OutFile'],
    'Remove-DomainUser':['-Identity','-Server', '-OutFile'],
    'Remove-ADUser':['-Identity','-Server', '-OutFile'],
    'Remove-DomainDMSA':['-Identity','-SearchBase','-Server', '-OutFile'],
    'Remove-DMSA':['-Identity','-SearchBase','-Server', '-OutFile'],
    'Remove-DomainGMSA':['-Identity','-SearchBase','-Server', '-OutFile'],
    'Remove-GMSA':['-Identity','-SearchBase','-Server', '-OutFile'],
    'Remove-DomainCATemplate':['-Identity','-SearchBase','-Server','-Select','-Where', '-Count', '-NoWrap', '-OutFile'],
    'Remove-CATemplate':['-Identity','-SearchBase','-Server','-Select', '-Where', '-Count', '-NoWrap', '-OutFile'],
    'Remove-DomainComputer':['-ComputerName','-BaseDN','-Server', '-OutFile'],
    'Remove-ADComputer':['-ComputerName','-BaseDN','-Server','-OutFile'],
    'Add-DomainGroupMember':['-Identity','-Members','-Server','-OutFile'],
    'Add-GroupMember':['-Identity','-Members','-Server', '-OutFile'],
    'Remove-DomainGroupMember':['-Identity','-Members','-Server', '-OutFile'],
    'Remove-GroupMember':['-Identity','-Members','-Server', '-OutFile'],
    'Add-DomainObjectAcl':['-PrincipalIdentity','-TargetIdentity','-Rights','-RightGUID','-Inheritance','-ACEType','-Server','-OutFile'],
    'Add-ObjectAcl':['-PrincipalIdentity','-TargetIdentity','-Rights','-RightGUID','-Inheritance','-ACEType','-Server','-OutFile'],
    'Add-DomainOU':['-Identity','-ProtectedFromAccidentalDeletion','-BaseDN','-Server','-OutFile'],
    'Add-OU':['-Identity','-ProtectedFromAccidentalDeletion','-BaseDN','-Server','-OutFile'],
    'Add-DomainGPO':['-Identity','-Description','-LinkTo','-BaseDN','-Server','-OutFile'],
    'Add-GPO':['-Identity','-Description','-LinkTo','-BaseDN','-Server','-OutFile'],
    'Remove-DomainOU':['-Identity','-DistinguishedName','-Server','-OutFile'],
    'Remove-OU':['-Identity','-DistinguishedName','-Server','-OutFile'],
    'Set-DomainObjectAcl':['-TargetIdentity','-ACEIndex','-ACEFingerprint','-DACLFingerprint','-AccessMask','-ACEType','-ACEFlags','-Server','-OutFile'],
    'Set-ObjectAcl':['-TargetIdentity','-ACEIndex','-ACEFingerprint','-DACLFingerprint','-AccessMask','-ACEType','-ACEFlags','-Server','-OutFile'],
    'Remove-DomainObjectAcl':['-PrincipalIdentity','-TargetIdentity','-Rights','-RightGUID','-Inheritance','-ACEType','-Server','-OutFile'],
    'Remove-ObjectAcl':['-PrincipalIdentity','-TargetIdentity','-Rights','-RightGUID','-Inheritance','-ACEType','-Server','-OutFile'],
    'Set-DomainObject':['-Identity','-Clear','-Set','-Append','-Remove','-SearchBase','-Server','-OutFile'],
    'Set-ADObject':['-Identity','-Clear','-Set','-Append','-Remove','-SearchBase','-Server','-OutFile'],
    'Set-DomainObjectDN':['-Identity','-DestinationDN','-SearchBase','-Server','-OutFile'],
    'Set-ADObjectDN':['-Identity','-DestinationDN','-SearchBase','-Server','-OutFile'],
    'Set-DomainDNSRecord':['-ZoneName','-RecordName','-RecordAddress','-OldAddress','-Server', '-OutFile'],
    'Remove-DomainDNSRecord':['-ZoneName','-RecordName','-BaseDN','-Legacy','-Forest','-NoCache','-Server', '-OutFile'],
    'Disable-DomainDNSRecord':['-ZoneName','-RecordName','-Server', '-OutFile'],
    'Restore-DomainObject':['-Identity','-NewName','-TargetPath','-Server','-OutFile'],
    'Restore-ADObject':['-Identity','-NewName','-TargetPath','-Server','-OutFile'],
    'Set-DomainCATemplate':['-Identity','-Clear','-Set','-Append','-Server', '-OutFile'],
    'Set-CATemplate':['-Identity','-Clear','-Set','-Append','-Server', '-OutFile'],
    'Add-DomainCATemplateAcl':['-Template','-PrincipalIdentity','-Rights','-Server', '-OutFile'],
    'Add-CATemplateAcl':['-Template','-PrincipalIdentity','-Rights','-Server', '-OutFile'],
    'Set-DomainUserPassword':['-Identity','-AccountPassword', '-OldPassword','-Hash','-Server','-OutFile'],
    'Set-DomainComputerPassword':['-Identity','-AccountPassword', '-OldPassword','-Hash','-Server','-OutFile'],
    'Set-DomainRBCD':['-Identity','-DelegateFrom','-SearchBase','-Server','-OutFile'],
    'Set-RBCD':['-Identity','-DelegateFrom','-SearchBase','-Server','-OutFile'],
    'Set-ShadowCredential':['-Identity','-Add','-Remove','-Clear','-List','-DeviceId','-Export','-CertOutFile','-PfxPassword','-NoPassword','-KeySize','-DRS','-SearchBase','-Server','-OutFile'],
    'Set-ShadowCred':['-Identity','-Add','-Remove','-Clear','-List','-DeviceId','-Export','-CertOutFile','-PfxPassword','-NoPassword','-KeySize','-DRS','-SearchBase','-Server','-OutFile'],
    'Get-ShadowCredential':['-Identity','-DRS','-SearchBase','-Server','-OutFile'],
    'Get-ShadowCred':['-Identity','-DRS','-SearchBase','-Server','-OutFile'],
    'Remove-ShadowCredential':['-Identity','-DeviceId','-All','-DRS','-SearchBase','-Server','-OutFile'],
    'Remove-ShadowCred':['-Identity','-DeviceId','-All','-DRS','-SearchBase','-Server','-OutFile'],
    'Set-DomainObjectOwner':['-TargetIdentity','-PrincipalIdentity','-SearchBase','-Server','-OutFile'],
    'Set-ObjectOwner':['-TargetIdentity','-PrincipalIdentity','-SearchBase','-Server','-OutFile'],
    'Set-NetService':['-Computer','-Name','-DisplayName','-Path','-Password','-ServiceType','-StartType','-DelayedStart','-ErrorControl','-ServiceStartName'],
    'Start-NetService':['-Computer','-Name'],
    'Stop-NetService':['-Computer','-Name'],
    'Add-GPLink':['-GUID','-TargetIdentity','-LinkEnabled','-Enforced','-TargetSearchBase','-GPOSearchBase','-Server','-OutFile'],
    'Remove-GPLink':['-GUID','-TargetIdentity','-TargetSearchBase','-GPOSearchBase','-Server','-OutFile'],
    'history':['-Last','-Unique','-NoNumber'],
    'Dump-Schema':['-Text', '-OutFile'],
    'Dump-ServerInfo':['-Text', '-OutFile'],
    'get_pool_stats':[],
    'whoami':[],
    'clear':[],
    'exit':[],
    'Get-Plugin':['-NoWrap', '-OutFile'],
    'Enable-Plugin':['-Name'],
    'Disable-Plugin':['-Name'],
}

def _split_partial(text):
    for suffix in ('', '"', "'"):
        try:
            return shlex.split(text + suffix)
        except ValueError:
            continue
    return []


class Completer(object):

    def __init__(self, schema_provider=None):
        self.schema_provider = schema_provider
        self._property_matches = []
        self._path_matches = []
        self._cached_schema_id = None
        self._cached_property_names = []

    def _property_names(self):
        if self.schema_provider is None:
            return []
        schema = self.schema_provider()
        attributes = getattr(schema, 'attribute_types', None)
        if not attributes:
            return []
        schema_id = id(schema)
        if schema_id != self._cached_schema_id:
            names = [info.name[0] for info in attributes.values() if info.name]
            self._cached_property_names = sorted(set(names), key=str.casefold)
            self._cached_schema_id = schema_id
        return self._cached_property_names

    def _complete_properties(self, text, right):
        quote = text[:1] if text.startswith(('"', "'")) else ''
        value = text[len(quote):]
        if value.endswith(('"', "'")):
            return []
        head, separator, prefix = value.rpartition(',')
        excluded = {name.casefold() for name in head.split(',')} if separator else set()
        suffix = right.split(None, 1)[0] if right and not right[0].isspace() else ''
        suffix = suffix.rstrip('"\'')
        tail, _, remaining = suffix.partition(',')
        excluded.update(name.casefold() for name in remaining.split(','))
        results = []
        for name in ['*', *self._property_names()]:
            if name.casefold() in excluded or not name.casefold().startswith(prefix.casefold()):
                continue
            if tail:
                if not name.casefold().endswith(tail.casefold()) or len(name) < len(prefix) + len(tail):
                    continue
                name = name[:-len(tail)]
            results.append(quote + head + separator + name)
        return results

    def _listdir(self, root):
        "List directory 'root' appending the path separator to subdirs."
        res = []
        try:
            entries = os.listdir(os.path.expanduser(root))
        except OSError:
            return res
        for name in entries:
            path = os.path.join(os.path.expanduser(root), name)
            if os.path.isdir(path):
                name += os.sep
            res.append(name)
        return res

    def _complete_path(self, path=None):
        "Perform completion of filesystem path."
        if not path:
            return self._listdir('.')
        expanded = os.path.expanduser(path)
        dirname, rest = os.path.split(path)
        tmp = dirname if dirname else '.'
        res = [os.path.join(dirname, p)
                for p in self._listdir(tmp) if p.startswith(rest)]
        if len(res) > 1 or not os.path.exists(expanded):
            return res
        if os.path.isdir(expanded):
            return [os.path.join(path, p) for p in self._listdir(path)]
        return [path + ' ']

    def complete(self, text, state):
        buffer = readline.get_line_buffer()
        begidx = readline.get_begidx()
        endidx = readline.get_endidx()

        argument_start = max(buffer.rfind(delimiter, 0, begidx) for delimiter in ' \t\n;') + 1
        replacement_offset = begidx - argument_start
        text = buffer[argument_start:endidx]
        left = buffer[:argument_start]
        right = buffer[endidx:]

        left_tokens = _split_partial(left)
        right_tokens = _split_partial(right)

        if not left_tokens:
            prefix = text.strip()
            results = [c + ' ' for c in list(COMMANDS.keys()) if c.casefold().startswith(prefix.casefold())] + [None]
            return results[state]

        cmd = left_tokens[0].strip().casefold()

        if cmd in (c.casefold() for c in COMMANDS.keys()):
            full_cmd = [c for c in list(COMMANDS.keys()) if c.casefold() == cmd][0]

            file_related_flags = ['-outfile']

            tokens_before_current_args = left_tokens[1:] if len(left_tokens) > 1 else []
            tokens_after_current_args = right_tokens
            used_flags = {t.casefold() for t in tokens_before_current_args + tokens_after_current_args if t.startswith('-')}

            prev_token = tokens_before_current_args[-1].casefold() if tokens_before_current_args else None

            if prev_token == '-properties' and not text.startswith('-') and '-Properties' in COMMANDS[full_cmd]:
                if state == 0:
                    self._property_matches = self._complete_properties(text, right)
                return self._property_matches[state][replacement_offset:] if state < len(self._property_matches) else None

            if prev_token in file_related_flags:
                if state == 0:
                    path_prefix = text if text else None
                    self._path_matches = self._complete_path(path_prefix)
                return self._path_matches[state][replacement_offset:] if state < len(self._path_matches) else None

            if text.startswith('-') or not text:
                available_flags = [arg for arg in COMMANDS[full_cmd] if arg.casefold() not in used_flags]
                results = [arg + ' ' for arg in available_flags if arg.casefold().startswith(text.casefold())] + [None]
                return results[state]

        return None

    def setup_completer(self):
        readline.set_completer_delims(' \t\n;,')
        readline.parse_and_bind("set completion-ignore-case on")
        readline.parse_and_bind("tab: complete")
        readline.parse_and_bind(r'"\C-l": clear-screen')
        readline.set_completer(self.complete)
