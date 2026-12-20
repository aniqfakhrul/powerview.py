RESOURCE = 'Resource'
RESOURCE_FACTORY = 'ResourceFactory'
ENUMERATION = 'Enumeration'
ACCOUNT_MANAGEMENT = 'AccountManagement'
TOPOLOGY_MANAGEMENT = 'TopologyManagement'

OPERATIONAL_ATTRIBUTES = {
    "rootDomainNamingContext",
    "namingContexts",
    "defaultNamingContext",
    "schemaNamingContext",
    "configurationNamingContext",
    "dnsHostName",
    "ldapServiceName",
    "supportedLDAPVersion",
    "supportedControl",
    "supportedCapabilities",
    "supportedSASLMechanisms",
    "domainControllerFunctionality",
    "forestFunctionality",
    "domainFunctionality",
    "highestCommittedUSN",
    "isSynchronized",
    "isGlobalCatalogReady",
    "currentTime"
}

COMMON_ATTRIBUTES = [
    "objectClass",
    "objectGUID",
    "objectSid",
    "sAMAccountName",
    "dnsHostName",
    "servicePrincipalName",
    "userPrincipalName",
    "memberOf",
    "member",
    "distinguishedName",
]

def __getattr__(name):
    if name == 'Server':
        from .core.server import Server
        globals()['Server'] = Server
        return Server
    if name == 'Connection':
        from .core.connection import Connection
        globals()['Connection'] = Connection
        return Connection
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
