// BastionFS Cedar Access Policies (Default-Deny)
//
// Example 1: Standard corporate share (RBAC)
// Members of "engineering" can read, write, and list on share "engineering-docs".
permit (
    principal,
    action in [Bastion::Action::"read", Bastion::Action::"write", Bastion::Action::"list"],
    resource
)
when {
    resource.share == "engineering-docs" &&
    principal.groups.contains("engineering")
};

// Example 2: High-security / defense share (RBAC + ABAC/MAC + Hardware Key Binding)
// Requires:
//  - Membership in the project group ("project-nord")
//  - Sufficient security clearance (principal.clearance >= resource.classification)
//  - Matching need-to-know compartment
//  - Hardware-backed client private key (TPM 2.0 / YubiKey / Secure Enclave / Smartcard)
permit (
    principal,
    action in [Bastion::Action::"read", Bastion::Action::"write", Bastion::Action::"list"],
    resource
)
when {
    resource.share == "defense-nord" &&
    principal.groups.contains("project-nord") &&
    principal.clearance >= resource.classification &&
    principal.compartments.contains(resource.compartment) &&
    context.device_hardware_backed == true
};

// Allow security-admins with matching clearance, compartment, and hardware key to delete in classified shares
permit (
    principal,
    action == Bastion::Action::"delete",
    resource
)
when {
    resource.share == "defense-nord" &&
    principal.groups.contains("security-admins") &&
    principal.clearance >= resource.classification &&
    principal.compartments.contains(resource.compartment) &&
    context.device_hardware_backed == true
};

// Explicit deny: Deleting files in classified shares always requires the security-admins role
forbid (
    principal,
    action == Bastion::Action::"delete",
    resource
)
when {
    resource.classification >= 2 &&
    !principal.groups.contains("security-admins")
};
