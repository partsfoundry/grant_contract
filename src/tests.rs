//! Pins every number [`VERSION`] covers, so a changed number fails here.

use crate::*;

/// **The identity and every number [`VERSION`] covers**, as literals. A line that changes raises
/// the breaking part in the same change.
#[test]
fn the_numbers_the_version_covers_are_pinned() {
    assert_eq!(INTERFACE_ID, 17);
    assert_eq!(VERSION, 0x0001_0000);

    assert_eq!(DOMAIN_SLOT, 7);
    assert_eq!(DIAGNOSTICS_SLOT, 8);
    assert_eq!(ENTROPY_SLOT, 9);
    assert_eq!(NETWORK_SLOT, 10);
    assert_eq!(MACHINE_SLOT, 11);
    assert_eq!(SHARE_SLOT, 12);
    assert_eq!(REBOOT_SLOT, 13);
    assert_eq!(SYNC_SLOT, 14);
    assert_eq!(INSTALLER_SLOT, 15);
    assert_eq!(INSTALLER_REPLY_SLOT, 16);
    assert_eq!(CATALOG_SLOT, 17);
    assert_eq!(INDEX_SOURCES_SLOT, 18);
    assert_eq!(SHELL_CONFIGURATION_SLOT, 21);
    assert_eq!(POWER_MANAGEMENT_CHIP_ROUTE_SLOT, 23);
    assert_eq!(SHELL_CONFIGURATION_VIRTUAL_ADDRESS, 0x00d0_1000);

    assert_eq!(MAXIMUM_VERB_BYTES, 16);
    assert_eq!(MAXIMUM_DECLARED_SHORT_OPTIONS, 16);
    let mut key = [0; MAXIMUM_VERB_BYTES];
    assert_eq!(
        verb_key(b"index", Some(b"update"), &mut key),
        Some(&b"index update"[..])
    );

    assert_eq!(ManifestAuthorities::NONE.bits(), 0);
    assert_eq!(ManifestAuthorities::CLOCK.bits(), 0x001);
    assert_eq!(ManifestAuthorities::CONFIGURATION.bits(), 0x002);
    assert_eq!(ManifestAuthorities::ENTROPY.bits(), 0x004);
    assert_eq!(ManifestAuthorities::NETWORK.bits(), 0x008);
    assert_eq!(ManifestAuthorities::DOMAIN.bits(), 0x010);
    assert_eq!(ManifestAuthorities::MACHINE.bits(), 0x020);
    assert_eq!(ManifestAuthorities::SHARE.bits(), 0x040);
    assert_eq!(ManifestAuthorities::INSTALLER.bits(), 0x080);
    assert_eq!(ManifestAuthorities::CATALOG.bits(), 0x100);
    assert_eq!(ManifestAuthorities::INDEXES.bits(), 0x200);
    assert_eq!(ManifestAuthorities::INDEXES_WRITE.bits(), 0x400);
    assert_eq!(ManifestAuthorities::ACTIVATION.bits(), 0x800);
    assert_eq!(ManifestAuthorities::ALL.bits(), 0xfff);

    assert_eq!(WordGrant::ReadOnly.rights(), 35);
    assert_eq!(WordGrant::ReadWrite.rights(), 39);
    assert_eq!(WordGrant::Create.rights(), 47);
    assert_eq!(IndexStoreDeclaration::Forbidden.rights(), None);
    assert_eq!(IndexStoreDeclaration::ReadOnly.rights(), Some(35));
    assert_eq!(IndexStoreDeclaration::ReadWrite.rights(), Some(47));

    // The letters keep their order, which numbers their bits.
    assert_eq!(ShortOptions::new(b"rf").letters(), b"rf");
    assert_eq!(ShortOptions::new(b"fr").letters(), b"fr");
}
