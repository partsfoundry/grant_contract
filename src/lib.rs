#![doc = include_str!("../README.md")]
//! ## The items
//!
//! A program's [`Manifest`] says what it may be granted: an integer argument, memory, a file, a
//! directory, its words, its streams, and the services it is endowed with rather than given on the
//! line. The capability slot numbers ([`DOMAIN_SLOT`], [`DIAGNOSTICS_SLOT`] and their neighbors)
//! say where a program finds each of those services, and [`narrow_by_verb`] narrows a manifest to
//! what one verb of the program needs. The spawner endows from a manifest, a planner binds a
//! command line against one, and a program reads its slots from the same numbers, so none of the
//! three keeps a copy. A program declares the pair [`INTERFACE_ID`] and [`VERSION`].
//!
//! `no_std`, no allocation, no input or output.

#![no_std]

/// This interface's version, 1.0: the breaking part in bits 31 to 16, the additions part in bits 15
/// to 0, held at zero, so any change a peer can see raises the breaking part. It covers every
/// number a second party compiles in:
///
/// - the capability slot numbers: [`DOMAIN_SLOT`], [`DIAGNOSTICS_SLOT`], [`ENTROPY_SLOT`],
///   [`NETWORK_SLOT`], [`MACHINE_SLOT`], [`SHARE_SLOT`], [`REBOOT_SLOT`], [`SYNC_SLOT`],
///   [`INSTALLER_SLOT`], [`INSTALLER_REPLY_SLOT`], [`CATALOG_SLOT`], [`INDEX_SOURCES_SLOT`],
///   [`SHELL_CONFIGURATION_SLOT`] and [`POWER_MANAGEMENT_CHIP_ROUTE_SLOT`];
/// - [`SHELL_CONFIGURATION_VIRTUAL_ADDRESS`];
/// - each bit of [`ManifestAuthorities`], which a verb record carries;
/// - [`MAXIMUM_VERB_BYTES`], and the key [`verb_key`] joins two words into;
/// - [`MAXIMUM_DECLARED_SHORT_OPTIONS`], and the order of an option set's letters, which numbers
///   their bits;
/// - the rights [`WordGrant::rights`] and [`IndexStoreDeclaration::rights`] answer.
///
/// `VERSION` rides in no message, only in the pair a program declares. The types, such as
/// [`Manifest`], are compiled in and travel in no layout this crate fixes, so a new field or
/// variant is a breaking release of the crate and not of this version.
pub const VERSION: u32 = 1 << 16;

/// This interface's identity in a program's `INTERFACES` note: 17, naming the capability slot
/// numbers the progenitor grants into and a program reads. The number is this interface's for good:
/// no other interface takes it, and a format change is a new version, never a new number. A
/// program declares the pair of this id and [`VERSION`].
pub const INTERFACE_ID: u64 = 17;

#[cfg(test)]
mod tests;

mod error;
mod manifest;
mod verbs;

pub use error::{ManifestError, ShortOptionsError, UnknownAuthorityBitsError, VerbError};

pub use manifest::{
    CATALOG_SLOT, DIAGNOSTICS_SLOT, DOMAIN_SLOT, DirectoryGrantDeclaration, ENTROPY_SLOT,
    FileGrantDeclaration, INDEX_SOURCES_SLOT, INSTALLER_REPLY_SLOT, INSTALLER_SLOT,
    IndexStoreDeclaration, InputDeclaration, MACHINE_SLOT, MAXIMUM_DECLARED_SHORT_OPTIONS,
    Manifest, MemoryGrantDeclaration, NETWORK_SLOT, NO_SHORT_OPTIONS, OutputDeclaration,
    POWER_MANAGEMENT_CHIP_ROUTE_SLOT, ProgramArgumentDeclaration, REBOOT_SLOT, SHARE_SLOT,
    SHELL_CONFIGURATION_SLOT, SHELL_CONFIGURATION_VIRTUAL_ADDRESS, SYNC_SLOT, ShortOptions,
    StartupContract, WordGrant,
};
pub use verbs::{
    MAXIMUM_VERB_BYTES, ManifestAuthorities, Verb, VerbGrant, narrow_by_verb, page_verb, verb_key,
};
