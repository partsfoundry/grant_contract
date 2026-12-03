//! **Authorities by verb**: a
//! program's manifest narrowed by the word a line gives after its name, so one program holds, per
//! line, only what that verb needs. A package manager's `list` reads the catalog; its `install`
//! also holds the installer and the network. The spawner holds each program's table, and a
//! program that carries its manifest as bytes carries the same list as a verb record.

use core::ops::{BitAnd, BitOr};

use crate::{IndexStoreDeclaration, Manifest, UnknownAuthorityBitsError, VerbError};

/// **The authorities a verb table may hand out**, as bits. Each names one of [`Manifest`]'s fields
/// the spawner endows from the manifest rather than from the line: nothing a person designates, so
/// a verb is the only thing on the line that can choose among them. A verb never widens:
/// [`narrow_by_verb`] keeps a field only when the manifest declares it **and** the verb names it.
///
/// The set operations are those of the `bitflags` crate, with the same names and meanings, and
/// [`Default`] is the empty set.
///
/// ```
/// use grant_contract::ManifestAuthorities;
/// let install = ManifestAuthorities::CATALOG | ManifestAuthorities::NETWORK;
/// let list = install.difference(ManifestAuthorities::NETWORK);
/// assert_eq!(list, ManifestAuthorities::CATALOG);
/// assert_eq!(install & list, list);
/// assert!(ManifestAuthorities::default().is_empty());
/// ```
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub struct ManifestAuthorities(u16);

impl ManifestAuthorities {
    /// Nothing. What a word that is no verb in the table is granted.
    pub const NONE: ManifestAuthorities = ManifestAuthorities(0);
    /// [`Manifest::clock`].
    pub const CLOCK: ManifestAuthorities = ManifestAuthorities(1 << 0);
    /// [`Manifest::configuration`].
    pub const CONFIGURATION: ManifestAuthorities = ManifestAuthorities(1 << 1);
    /// [`Manifest::entropy`].
    pub const ENTROPY: ManifestAuthorities = ManifestAuthorities(1 << 2);
    /// [`Manifest::network`].
    pub const NETWORK: ManifestAuthorities = ManifestAuthorities(1 << 3);
    /// [`Manifest::domain`].
    pub const DOMAIN: ManifestAuthorities = ManifestAuthorities(1 << 4);
    /// [`Manifest::machine_statistics`].
    pub const MACHINE: ManifestAuthorities = ManifestAuthorities(1 << 5);
    /// [`Manifest::job_budget`].
    pub const SHARE: ManifestAuthorities = ManifestAuthorities(1 << 6);
    /// [`Manifest::installer`], and with it [`Manifest::console_input`], which has no bit of its
    /// own: a verb that names this keeps both, and a verb that does not keeps neither.
    pub const INSTALLER: ManifestAuthorities = ManifestAuthorities(1 << 7);
    /// [`Manifest::catalog`].
    pub const CATALOG: ManifestAuthorities = ManifestAuthorities(1 << 8);
    /// [`Manifest::index_store`], read only.
    pub const INDEXES: ManifestAuthorities = ManifestAuthorities(1 << 9);
    /// [`Manifest::index_store`], read and written: a package manager's update. Holds nothing without
    /// [`ManifestAuthorities::INDEXES`].
    pub const INDEXES_WRITE: ManifestAuthorities = ManifestAuthorities(1 << 10);
    /// [`Manifest::activation_directory`]: `activation/`, read only, in place of the index store
    /// (a package manager's list of available upgrades).
    pub const ACTIVATION: ManifestAuthorities = ManifestAuthorities(1 << 11);
    /// Every bit above, and no other.
    pub const ALL: ManifestAuthorities = ManifestAuthorities((1 << 12) - 1);

    /// Every bit in either set.
    pub const fn union(self, other: ManifestAuthorities) -> ManifestAuthorities {
        ManifestAuthorities(self.0 | other.0)
    }

    /// Whether every bit of `other` is in this set.
    pub const fn contains(self, other: ManifestAuthorities) -> bool {
        self.0 & other.0 == other.0
    }

    /// The bits, as a verb record carries them.
    pub const fn bits(self) -> u16 {
        self.0
    }

    /// Every bit in both sets: what [`narrow_by_verb`] keeps of a manifest's authorities.
    pub const fn intersection(self, other: ManifestAuthorities) -> ManifestAuthorities {
        ManifestAuthorities(self.0 & other.0)
    }

    /// Every bit of this set that is not in `other`.
    pub const fn difference(self, other: ManifestAuthorities) -> ManifestAuthorities {
        ManifestAuthorities(self.0 & !other.0)
    }

    /// Whether the set holds no bit.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// The set these bits name, or `None` if any bit names no authority.
    /// Its `TryFrom<u16>` answers which bits instead.
    ///
    /// ```
    /// use grant_contract::ManifestAuthorities;
    /// let read = ManifestAuthorities::CATALOG.union(ManifestAuthorities::INDEXES);
    /// assert_eq!(ManifestAuthorities::from_bits(read.bits()), Some(read));
    /// assert_eq!(ManifestAuthorities::from_bits(1 << 12), None);
    /// ```
    pub const fn from_bits(bits: u16) -> Option<ManifestAuthorities> {
        if bits & !ManifestAuthorities::ALL.0 == 0 {
            Some(ManifestAuthorities(bits))
        } else {
            None
        }
    }

    /// **Each authority in the set, with its constant's name**, lowest bit first.
    ///
    /// **Provisional name**, after the `bitflags` crate's method of the same name and meaning.
    ///
    /// ```
    /// use grant_contract::ManifestAuthorities;
    /// let install = ManifestAuthorities::CATALOG | ManifestAuthorities::NETWORK;
    /// let mut names = install.iter_names();
    /// assert_eq!(names.next(), Some(("NETWORK", ManifestAuthorities::NETWORK)));
    /// assert_eq!(names.next(), Some(("CATALOG", ManifestAuthorities::CATALOG)));
    /// assert_eq!(names.next(), None);
    /// ```
    pub fn iter_names(self) -> impl Iterator<Item = (&'static str, ManifestAuthorities)> {
        NAMED_AUTHORITIES
            .iter()
            .copied()
            .filter(move |&(_, one)| self.contains(one))
    }

    /// **The one authority a constant's name spells**, such as `"NETWORK"`, or `None` for any
    /// other string. `NONE` and `ALL` name sets, not one authority, and answer `None`.
    ///
    /// **Provisional name**, after the `bitflags` crate's method of the same name and meaning.
    ///
    /// ```
    /// use grant_contract::ManifestAuthorities;
    /// assert_eq!(ManifestAuthorities::from_name("SHARE"), Some(ManifestAuthorities::SHARE));
    /// assert_eq!(ManifestAuthorities::from_name("share"), None);
    /// ```
    pub fn from_name(name: &str) -> Option<ManifestAuthorities> {
        NAMED_AUTHORITIES
            .iter()
            .find(|&&(n, _)| n == name)
            .map(|&(_, one)| one)
    }
}

/// Each single authority and its constant's name, lowest bit first.
const NAMED_AUTHORITIES: [(&str, ManifestAuthorities); 12] = [
    ("CLOCK", ManifestAuthorities::CLOCK),
    ("CONFIGURATION", ManifestAuthorities::CONFIGURATION),
    ("ENTROPY", ManifestAuthorities::ENTROPY),
    ("NETWORK", ManifestAuthorities::NETWORK),
    ("DOMAIN", ManifestAuthorities::DOMAIN),
    ("MACHINE", ManifestAuthorities::MACHINE),
    ("SHARE", ManifestAuthorities::SHARE),
    ("INSTALLER", ManifestAuthorities::INSTALLER),
    ("CATALOG", ManifestAuthorities::CATALOG),
    ("INDEXES", ManifestAuthorities::INDEXES),
    ("INDEXES_WRITE", ManifestAuthorities::INDEXES_WRITE),
    ("ACTIVATION", ManifestAuthorities::ACTIVATION),
];

impl Default for ManifestAuthorities {
    /// [`ManifestAuthorities::NONE`].
    fn default() -> Self {
        ManifestAuthorities::NONE
    }
}

impl BitOr for ManifestAuthorities {
    type Output = ManifestAuthorities;

    /// [`ManifestAuthorities::union`].
    fn bitor(self, other: ManifestAuthorities) -> ManifestAuthorities {
        self.union(other)
    }
}

impl BitAnd for ManifestAuthorities {
    type Output = ManifestAuthorities;

    /// [`ManifestAuthorities::intersection`].
    fn bitand(self, other: ManifestAuthorities) -> ManifestAuthorities {
        self.intersection(other)
    }
}

impl TryFrom<u16> for ManifestAuthorities {
    type Error = UnknownAuthorityBitsError;

    /// The set `bits` names.
    ///
    /// # Errors
    ///
    /// [`UnknownAuthorityBitsError`] when any bit names no authority; it carries those bits.
    fn try_from(bits: u16) -> Result<Self, Self::Error> {
        ManifestAuthorities::from_bits(bits).ok_or(UnknownAuthorityBitsError {
            unknown: bits & !ManifestAuthorities::ALL.0,
        })
    }
}

/// **A verb, checked**: the word a line gives after a program's name, or that word, one space and
/// the word after it, for a verb whose option changes what it holds (`list -u`). Held inline, at
/// most [`MAXIMUM_VERB_BYTES`] bytes, so a table decoded from bytes needs no allocation.
///
/// [`try_new`](Verb::try_new) refuses a verb no line can spell: an empty one, one longer than
/// [`MAXIMUM_VERB_BYTES`], and one whose spaces do not separate exactly two words.
///
/// **Provisional name.**
///
/// ```
/// use grant_contract::Verb;
/// const LIST_UPGRADES: Verb = Verb::new(b"list -u");
/// assert_eq!(LIST_UPGRADES.as_bytes(), b"list -u");
/// ```
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub struct Verb {
    bytes: [u8; MAXIMUM_VERB_BYTES],
    length_bytes: u8,
}

impl Verb {
    /// **A verb from its bytes**, if it is one a line can spell.
    ///
    /// # Errors
    ///
    /// Checked in this order:
    ///
    /// - [`VerbError::Empty`] for no bytes;
    /// - [`VerbError::TooLong`] for more than [`MAXIMUM_VERB_BYTES`];
    /// - [`VerbError::MisplacedSpace`] for a space that does not stand alone between two words:
    ///   a first or last byte, or a second space. It carries the space's offset.
    ///
    /// ```
    /// use grant_contract::{Verb, VerbError};
    /// assert_eq!(Verb::try_new(b"install")?.as_bytes(), b"install");
    /// assert_eq!(Verb::try_new(b""), Err(VerbError::Empty));
    /// assert_eq!(Verb::try_new(b"seventeen-bytes-a"), Err(VerbError::TooLong));
    /// assert!(matches!(
    ///     Verb::try_new(b"list -u -a"),
    ///     Err(VerbError::MisplacedSpace { offset: 7, .. })
    /// ));
    /// # Ok::<(), VerbError>(())
    /// ```
    pub const fn try_new(verb: &[u8]) -> Result<Verb, VerbError> {
        if verb.is_empty() {
            return Err(VerbError::Empty);
        }
        if verb.len() > MAXIMUM_VERB_BYTES {
            return Err(VerbError::TooLong);
        }
        let mut bytes = [0u8; MAXIMUM_VERB_BYTES];
        let mut spaces = 0;
        let mut i = 0;
        while i < verb.len() {
            if verb[i] == b' ' {
                spaces += 1;
                if i == 0 || i + 1 == verb.len() || spaces > 1 {
                    return Err(VerbError::MisplacedSpace { offset: i });
                }
            }
            bytes[i] = verb[i];
            i += 1;
        }
        Ok(Verb {
            bytes,
            length_bytes: verb.len() as u8,
        })
    }

    /// [`try_new`](Verb::try_new) for a table written in source, where a bad verb is a compile
    /// error rather than a value.
    ///
    /// # Panics
    ///
    /// When [`try_new`](Verb::try_new) refuses `verb`. In a `const` that panic is a compile
    /// error; a caller holding bytes it did not write calls [`try_new`](Verb::try_new) instead.
    ///
    /// ```
    /// use grant_contract::Verb;
    /// const INSTALL: Verb = Verb::new(b"install");
    /// assert_eq!(INSTALL.as_bytes(), b"install");
    /// ```
    pub const fn new(verb: &[u8]) -> Verb {
        match Verb::try_new(verb) {
            Ok(v) => v,
            Err(_) => panic!("a verb is one or two words of at most 16 bytes, one space between"),
        }
    }

    /// The verb's bytes, as a line spells it.
    pub const fn as_bytes(&self) -> &[u8] {
        self.bytes.split_at(self.length_bytes as usize).0
    }

    /// Whether `other` is the same verb, for a `const` caller, which `==` is not yet.
    pub(crate) const fn is(&self, other: &Verb) -> bool {
        if self.length_bytes != other.length_bytes {
            return false;
        }
        let mut i = 0;
        while i < self.length_bytes as usize {
            if self.bytes[i] != other.bytes[i] {
                return false;
            }
            i += 1;
        }
        true
    }
}

impl TryFrom<&[u8]> for Verb {
    type Error = VerbError;

    /// [`Verb::try_new`].
    ///
    /// # Errors
    ///
    /// Those of [`Verb::try_new`].
    fn try_from(verb: &[u8]) -> Result<Self, Self::Error> {
        Verb::try_new(verb)
    }
}

/// **One verb and what it is granted**: a package manager's `list` reads the catalog and nothing
/// else; its `install` also holds the installer and the network. A list of these pairs is the
/// whole of a verb table, in the spawner's row for a program or in the manifest a program carries
/// as bytes, whose verb record is the same list. [`Manifest::check`] checks a table against its
/// manifest.
///
/// ```
/// use grant_contract::*;
/// let list = VerbGrant { verb: Verb::new(b"list"), authorities: ManifestAuthorities::CATALOG };
/// let install = VerbGrant { verb: Verb::new(b"install"), authorities: ManifestAuthorities::NETWORK };
/// let catalog = Manifest {
///     catalog: true,
///     program_argument: ProgramArgumentDeclaration::Forbidden,
///     memory_grant: MemoryGrantDeclaration::Forbidden, file: FileGrantDeclaration::Forbidden,
///     directory: DirectoryGrantDeclaration::Forbidden, short_options: NO_SHORT_OPTIONS,
///     output: OutputDeclaration::Bytes, input: InputDeclaration::Forbidden,
///     index_store: IndexStoreDeclaration::Forbidden, startup: StartupContract::Native,
///     reports: true, interruptible: false, clock: false, domain: false, configuration: false,
///     entropy: false, network: false, machine_statistics: false, job_budget: false, reboot: false,
///     sync: false, installer: false, activation_directory: false, console_input: false,
/// };
/// assert_eq!(catalog.check(&[list]), Ok(()));
/// assert!(matches!(
///     catalog.check(&[list, install]),
///     Err(ManifestError::UndeclaredAuthority { index: 1, .. })
/// ));
/// assert!(matches!(
///     catalog.check(&[list, list]),
///     Err(ManifestError::RepeatedVerb { index: 1, .. })
/// ));
/// ```
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub struct VerbGrant {
    /// The verb. [`narrow_by_verb`] tries a line's two words first and then the first alone.
    pub verb: Verb,
    /// What a line with this verb is endowed with, of what the manifest declares.
    pub authorities: ManifestAuthorities,
}

/// The longest verb a verb table may hold, in bytes: a verb record a program carries gives each
/// sixteen.
pub const MAXIMUM_VERB_BYTES: usize = 16;

/// **The authorities `m` declares**: the bit of each field [`ManifestAuthorities`] names that the
/// manifest sets, [`ManifestAuthorities::INDEXES`] for an index store held at all, and
/// [`ManifestAuthorities::INDEXES_WRITE`] for one held read and written.
pub(crate) const fn declared_authorities(m: &Manifest) -> ManifestAuthorities {
    bit(m.clock, ManifestAuthorities::CLOCK)
        .union(bit(m.configuration, ManifestAuthorities::CONFIGURATION))
        .union(bit(m.entropy, ManifestAuthorities::ENTROPY))
        .union(bit(m.network, ManifestAuthorities::NETWORK))
        .union(bit(m.domain, ManifestAuthorities::DOMAIN))
        .union(bit(m.machine_statistics, ManifestAuthorities::MACHINE))
        .union(bit(m.job_budget, ManifestAuthorities::SHARE))
        .union(bit(m.installer, ManifestAuthorities::INSTALLER))
        .union(bit(m.catalog, ManifestAuthorities::CATALOG))
        .union(bit(
            !matches!(m.index_store, IndexStoreDeclaration::Forbidden),
            ManifestAuthorities::INDEXES,
        ))
        .union(bit(
            matches!(m.index_store, IndexStoreDeclaration::ReadWrite),
            ManifestAuthorities::INDEXES_WRITE,
        ))
        .union(bit(m.activation_directory, ManifestAuthorities::ACTIVATION))
}

/// `authority` when `declared`, and nothing otherwise.
const fn bit(declared: bool, authority: ManifestAuthorities) -> ManifestAuthorities {
    if declared {
        authority
    } else {
        ManifestAuthorities::NONE
    }
}

/// **A manifest narrowed by the verb a line used**, so one program can serve every verb: each field
/// [`ManifestAuthorities`] names is kept only when the manifest declares it and the verb's entry
/// names it. A `verb` not in the table, or none, keeps none of them, and so does an empty table: the
/// program runs holding only what no verb chooses, and says what it takes. A caller whose program
/// has no verbs endows from the manifest itself and does not call this.
///
/// `verb` is one word, or a verb and its option joined by one space, the key [`verb_key`] builds.
/// The entry that spells all of `verb` wins; with none, the entry for the bytes before the first
/// space does. So `list -x` narrows as `list` when the table has no `list -x`.
///
/// So a package manager's `list` cannot reach the installer or the network, just as `watch` holds
/// exactly what `ps` holds when they are two programs. The shell calls this to plan and preview,
/// and the spawner to endow, each with the word it read from the same argv, so they agree.
///
/// Two fields follow a bit that is not their own:
///
/// - [`Manifest::console_input`] is kept exactly when [`ManifestAuthorities::INSTALLER`] is, since
///   the owner's yes to an install is the one thing read through it;
/// - [`Manifest::index_store`] is kept read and written only under both
///   [`ManifestAuthorities::INDEXES`] and [`ManifestAuthorities::INDEXES_WRITE`], read only under
///   [`ManifestAuthorities::INDEXES`], and not at all otherwise.
///
/// **What a verb cannot take away.** These fields have no bit, so the narrowed manifest keeps them
/// as declared under every verb, under a word that is no verb, and under no word at all:
/// [`reports`](Manifest::reports), [`interruptible`](Manifest::interruptible),
/// [`reboot`](Manifest::reboot), [`sync`](Manifest::sync),
/// [`program_argument`](Manifest::program_argument), [`memory_grant`](Manifest::memory_grant),
/// [`file`](Manifest::file), [`directory`](Manifest::directory),
/// [`short_options`](Manifest::short_options), [`output`](Manifest::output),
/// [`input`](Manifest::input) and [`startup`](Manifest::startup).
pub fn narrow_by_verb(m: &Manifest, verbs: &[VerbGrant], verb: Option<&[u8]>) -> Manifest {
    let first = verb.map(|v| v.split(|&b| b == b' ').next().unwrap_or(v));
    let find = |key: Option<&[u8]>| verbs.iter().find(|v| Some(v.verb.as_bytes()) == key);
    let g = find(verb)
        .or_else(|| find(first))
        .map_or(ManifestAuthorities::NONE, |v| v.authorities);
    Manifest {
        clock: m.clock && g.contains(ManifestAuthorities::CLOCK),
        configuration: m.configuration && g.contains(ManifestAuthorities::CONFIGURATION),
        entropy: m.entropy && g.contains(ManifestAuthorities::ENTROPY),
        network: m.network && g.contains(ManifestAuthorities::NETWORK),
        domain: m.domain && g.contains(ManifestAuthorities::DOMAIN),
        machine_statistics: m.machine_statistics && g.contains(ManifestAuthorities::MACHINE),
        job_budget: m.job_budget && g.contains(ManifestAuthorities::SHARE),
        installer: m.installer && g.contains(ManifestAuthorities::INSTALLER),
        catalog: m.catalog && g.contains(ManifestAuthorities::CATALOG),
        activation_directory: m.activation_directory && g.contains(ManifestAuthorities::ACTIVATION),
        // **Standard input rides with the installer**: the owner's yes at install is the one thing
        // read through it, so a verb that holds no installer reads nothing typed.
        console_input: m.console_input && g.contains(ManifestAuthorities::INSTALLER),
        index_store: match m.index_store {
            IndexStoreDeclaration::ReadWrite
                if g.contains(
                    ManifestAuthorities::INDEXES.union(ManifestAuthorities::INDEXES_WRITE),
                ) =>
            {
                IndexStoreDeclaration::ReadWrite
            }
            IndexStoreDeclaration::ReadWrite | IndexStoreDeclaration::ReadOnly
                if g.contains(ManifestAuthorities::INDEXES) =>
            {
                IndexStoreDeclaration::ReadOnly
            }
            _ => IndexStoreDeclaration::Forbidden,
        },
        ..*m
    }
}

/// **The key [`narrow_by_verb`] looks up for a verb and the word after it**, copied into `out`: the
/// verb, then a space and the word after it when both fit in [`MAXIMUM_VERB_BYTES`] bytes, which is the
/// key a verb with an option has (`list -u`). `None` for an empty verb, one longer than
/// [`MAXIMUM_VERB_BYTES`], or one that holds a space itself. The word after it is not checked: an
/// empty one, or one that does not fit, leaves the verb alone as the key, and one that holds a
/// space makes a key no [`Verb`] spells, so [`narrow_by_verb`] falls back to the verb.
/// [`page_verb`] reads its two words off an argument page, and a planner that reads them off a
/// command line calls this with the same two.
///
/// ```
/// use grant_contract::{MAXIMUM_VERB_BYTES, verb_key};
/// let mut out = [0u8; MAXIMUM_VERB_BYTES];
/// assert_eq!(verb_key(b"list", Some(b"-u"), &mut out), Some(&b"list -u"[..]));
/// assert_eq!(verb_key(b"list", None, &mut out), Some(&b"list"[..]));
/// assert_eq!(verb_key(b"two words", None, &mut out), None);
/// ```
pub fn verb_key<'o>(
    verb: &[u8],
    option: Option<&[u8]>,
    out: &'o mut [u8; MAXIMUM_VERB_BYTES],
) -> Option<&'o [u8]> {
    if verb.is_empty() || verb.len() > MAXIMUM_VERB_BYTES || verb.contains(&b' ') {
        return None;
    }
    out[..verb.len()].copy_from_slice(verb);
    let mut len = verb.len();
    if let Some(option) =
        option.filter(|o| !o.is_empty() && len + 1 + o.len() <= MAXIMUM_VERB_BYTES)
    {
        out[len] = b' ';
        out[len + 1..len + 1 + option.len()].copy_from_slice(option);
        len += 1 + option.len();
    }
    Some(&out[..len])
}

/// **The verb on an argument page**: its `argv[1]`, and `argv[2]` after a space when both fit,
/// as the program will read them. A planner that assembles the page from a line reads the verb off
/// the same page, which is what the spawner holds. `None` for a page that does not parse or has no
/// `argv[1]`, and whenever [`verb_key`] refuses `argv[1]`: an empty word, one longer than
/// [`MAXIMUM_VERB_BYTES`] or one holding a space. Words past `argv[2]` are not read, and `argv[2]`
/// is treated as [`verb_key`] treats the word after its verb.
///
/// ```
/// use grant_contract::{MAXIMUM_VERB_BYTES, page_verb};
/// use program_argument_contract::{PAGE_BYTES, PageBuilder};
/// let mut page = [0u8; PAGE_BYTES];
/// let mut builder = PageBuilder::new(&mut page);
/// for word in ["packages", "list", "-u"] {
///     builder.push(word.as_bytes()).map_err(|_| "the page is full")?;
/// }
/// builder.finish().map_err(|_| "the page is full")?;
/// let mut out = [0u8; MAXIMUM_VERB_BYTES];
/// assert_eq!(page_verb(&page, &mut out), Some(&b"list -u"[..]));
/// # Ok::<(), &str>(())
/// ```
pub fn page_verb<'o>(page: &[u8], out: &'o mut [u8; MAXIMUM_VERB_BYTES]) -> Option<&'o [u8]> {
    let arguments = parse(page)?;
    let mut words = arguments.iter().skip(1);
    let verb = words.next()?;
    verb_key(verb, words.next(), out)
}

/// The argument page `page` holds, or `None` when it is not one page long or does not parse.
fn parse(page: &[u8]) -> Option<program_argument_contract::ArgumentPage<'_>> {
    let page: &[u8; program_argument_contract::PAGE_BYTES] = page.try_into().ok()?;
    program_argument_contract::ArgumentPage::parse(page).ok()
}

#[cfg(kani)]
mod verification;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        DirectoryGrantDeclaration, FileGrantDeclaration, InputDeclaration, MemoryGrantDeclaration,
        NO_SHORT_OPTIONS, OutputDeclaration, ProgramArgumentDeclaration, StartupContract,
    };

    /// A manifest that declares nothing, for a test to set the fields it is about.
    const NOTHING: Manifest = Manifest {
        program_argument: ProgramArgumentDeclaration::Forbidden,
        memory_grant: MemoryGrantDeclaration::Forbidden,
        file: FileGrantDeclaration::Forbidden,
        directory: DirectoryGrantDeclaration::Forbidden,
        short_options: NO_SHORT_OPTIONS,
        output: OutputDeclaration::Bytes,
        input: InputDeclaration::Forbidden,
        reports: true,
        interruptible: false,
        clock: false,
        domain: false,
        configuration: false,
        entropy: false,
        network: false,
        machine_statistics: false,
        job_budget: false,
        reboot: false,
        sync: false,
        installer: false,
        catalog: false,
        index_store: IndexStoreDeclaration::Forbidden,
        activation_directory: false,
        console_input: false,
        startup: StartupContract::Std,
    };

    /// An argument page carrying `words`, as a spawner receives one.
    fn page(words: &[&[u8]]) -> [u8; program_argument_contract::PAGE_BYTES] {
        let mut page = [0u8; program_argument_contract::PAGE_BYTES];
        let mut builder = program_argument_contract::PageBuilder::new(&mut page);
        for word in words {
            builder.push(word).unwrap();
        }
        builder.finish().unwrap();
        page
    }

    /// **A page's verb fits the key buffer, and an empty word is no verb.** A shell's reading
    /// caps a word at [`MAXIMUM_VERB_BYTES`] before it reaches [`verb_key`], but a spawner reads the
    /// page, where an argument may be any length: one byte too long would overrun `out`.
    #[test]
    fn a_page_verb_is_bounded_and_never_empty() {
        let read = |words: &[&[u8]]| {
            let page = page(words);
            let mut out = [0u8; MAXIMUM_VERB_BYTES];
            page_verb(&page, &mut out).map(<[u8]>::to_vec)
        };
        assert_eq!(
            read(&[b"packages", b"sixteen-bytes-ab"]),
            Some(b"sixteen-bytes-ab".to_vec())
        );
        assert_eq!(read(&[b"packages", b"seventeen-bytes-a"]), None);
        assert_eq!(read(&[b"packages", b"", b"-u"]), None);
    }

    /// **Each authority a verb can choose is narrowed on its own.** A manifest declaring all twelve,
    /// and a table with one verb per authority: each verb keeps its one, and only that one.
    #[test]
    fn each_field_is_narrowed_by_its_own_bit() {
        let all = Manifest {
            clock: true,
            configuration: true,
            entropy: true,
            network: true,
            domain: true,
            machine_statistics: true,
            job_budget: true,
            installer: true,
            catalog: true,
            index_store: IndexStoreDeclaration::ReadWrite,
            activation_directory: true,
            console_input: true,
            ..NOTHING
        };
        let one = |verb: &[u8], authorities| VerbGrant {
            verb: Verb::new(verb),
            authorities,
        };
        let table = [
            one(b"a", ManifestAuthorities::CLOCK),
            one(b"b", ManifestAuthorities::CONFIGURATION),
            one(b"c", ManifestAuthorities::ENTROPY),
            one(b"d", ManifestAuthorities::NETWORK),
            one(b"e", ManifestAuthorities::DOMAIN),
            one(b"f", ManifestAuthorities::MACHINE),
            one(b"g", ManifestAuthorities::SHARE),
            one(b"h", ManifestAuthorities::INSTALLER),
            one(b"i", ManifestAuthorities::CATALOG),
            one(b"j", ManifestAuthorities::INDEXES),
            one(
                b"k",
                ManifestAuthorities::INDEXES.union(ManifestAuthorities::INDEXES_WRITE),
            ),
            one(b"l", ManifestAuthorities::ACTIVATION),
        ];
        for v in &table {
            let n = narrow_by_verb(&all, &table, Some(v.verb.as_bytes()));
            let held = [
                n.clock,
                n.configuration,
                n.entropy,
                n.network,
                n.domain,
                n.machine_statistics,
                n.job_budget,
                n.installer,
                n.catalog,
                n.index_store != IndexStoreDeclaration::Forbidden,
                n.index_store == IndexStoreDeclaration::ReadWrite,
                n.activation_directory,
            ];
            let bits = held
                .iter()
                .enumerate()
                .filter(|(_, h)| **h)
                .fold(0u16, |b, (i, _)| b | 1 << i);
            assert_eq!(bits, v.authorities.bits(), "verb {:?}", v.verb);
            assert_eq!(
                n.console_input, n.installer,
                "stdin rides with the installer"
            );
        }
    }

    /// The set of every authority is the twelve bits and no thirteenth, and a union keeps a bit both
    /// sides hold.
    #[test]
    fn all_is_twelve_bits_and_a_union_keeps_shared_bits() {
        assert_eq!(ManifestAuthorities::ALL.bits(), 0xfff);
        assert_eq!(ManifestAuthorities::from_bits(1 << 12), None);
        assert_eq!(
            ManifestAuthorities::CLOCK.union(ManifestAuthorities::CLOCK),
            ManifestAuthorities::CLOCK
        );
        assert_eq!(
            ManifestAuthorities::CLOCK
                .union(ManifestAuthorities::CLOCK.union(ManifestAuthorities::SHARE))
                .bits(),
            ManifestAuthorities::CLOCK.bits() | ManifestAuthorities::SHARE.bits()
        );
    }

    #[test]
    fn verb_key_joins_verb_and_option_with_one_space() {
        let mut out = [0u8; MAXIMUM_VERB_BYTES];
        assert_eq!(verb_key(b"list", None, &mut out), Some(&b"list"[..]));
        let mut out = [0u8; MAXIMUM_VERB_BYTES];
        assert_eq!(
            verb_key(b"list", Some(b"-u"), &mut out),
            Some(&b"list -u"[..])
        );
        let mut out = [0u8; MAXIMUM_VERB_BYTES];
        assert_eq!(verb_key(b"list", Some(b""), &mut out), Some(&b"list"[..]));
    }

    #[test]
    fn verb_key_refuses_an_empty_long_or_spaced_verb() {
        let mut out = [0u8; MAXIMUM_VERB_BYTES];
        assert_eq!(verb_key(b"", None, &mut out), None);
        assert_eq!(verb_key(b"a b", None, &mut out), None);
        let long = [b'x'; MAXIMUM_VERB_BYTES + 1];
        assert_eq!(verb_key(&long, None, &mut out), None);
        let exact = [b'x'; MAXIMUM_VERB_BYTES];
        assert_eq!(verb_key(&exact, None, &mut out), Some(&exact[..]));
    }

    #[test]
    fn verb_key_drops_an_option_that_does_not_fit() {
        // 10 + 1 + 5 = 16 fits exactly; one more byte does not.
        let verb = [b'v'; 10];
        let mut out = [0u8; MAXIMUM_VERB_BYTES];
        let key = verb_key(&verb, Some(b"-aaaa"), &mut out).unwrap();
        assert_eq!(key.len(), 16);
        assert_eq!(key[10], b' ');
        assert_eq!(&key[11..], b"-aaaa");
        let mut out = [0u8; MAXIMUM_VERB_BYTES];
        assert_eq!(verb_key(&verb, Some(b"-aaaaa"), &mut out), Some(&verb[..]));
    }

    /// **A bit set reads back only when every bit names an authority.** Every one of the twelve
    /// does, alone and all together; a bit above them, alone or beside a known one, is refused.
    #[test]
    fn from_bits_refuses_a_bit_that_names_no_authority() {
        for bit in 0..12 {
            let one = ManifestAuthorities::from_bits(1 << bit);
            assert_eq!(one.map(ManifestAuthorities::bits), Some(1 << bit));
        }
        assert_eq!(
            ManifestAuthorities::from_bits(ManifestAuthorities::ALL.bits()),
            Some(ManifestAuthorities::ALL)
        );
        assert_eq!(
            ManifestAuthorities::from_bits(0),
            Some(ManifestAuthorities::NONE)
        );
        assert_eq!(ManifestAuthorities::from_bits(1 << 12), None);
        assert_eq!(ManifestAuthorities::from_bits(1 << 12 | 1), None);
        assert_eq!(ManifestAuthorities::from_bits(u16::MAX), None);
    }

    /// **`TryFrom<u16>` answers what `from_bits` answers, and names the bits it refused.**
    #[test]
    fn try_from_names_the_bits_that_name_no_authority() {
        for bits in [0, 1, 0x0fff, 0x1000, 0x1001, 0x8000, u16::MAX] {
            let tried = ManifestAuthorities::try_from(bits);
            assert_eq!(
                tried.ok(),
                ManifestAuthorities::from_bits(bits),
                "bits {bits:#x}"
            );
            if let Err(refused) = tried {
                assert_eq!(refused.unknown_bits(), bits & 0xf000);
            }
        }
    }

    /// **The set operations agree with the bit operations on every pair of known sets**, and the
    /// operators are the methods.
    #[test]
    fn the_set_operations_are_the_bit_operations() {
        let sets = [0u16, 1, 0x0003, 0x0a50, 0x0fff, 0x0800];
        for a in sets {
            for b in sets {
                let (x, y) = (ManifestAuthorities(a), ManifestAuthorities(b));
                assert_eq!(x.intersection(y).bits(), a & b);
                assert_eq!(x.difference(y).bits(), a & !b);
                assert_eq!(x | y, x.union(y));
                assert_eq!(x & y, x.intersection(y));
            }
            assert_eq!(ManifestAuthorities(a).is_empty(), a == 0);
        }
        assert_eq!(ManifestAuthorities::default(), ManifestAuthorities::NONE);
    }

    /// **Each of the twelve authorities has its constant's name, in bit order**, a name reads
    /// back as its one authority, and the set names of `NONE` and `ALL` read as nothing.
    #[test]
    fn each_authority_reads_back_by_its_name() {
        let mut bit = 0;
        for (name, one) in ManifestAuthorities::ALL.iter_names() {
            assert_eq!(one.bits(), 1 << bit, "{name}");
            assert_eq!(ManifestAuthorities::from_name(name), Some(one));
            bit += 1;
        }
        assert_eq!(bit, 12);
        assert_eq!(ManifestAuthorities::NONE.iter_names().count(), 0);
        let some = ManifestAuthorities::CLOCK | ManifestAuthorities::ACTIVATION;
        assert!(
            some.iter_names()
                .map(|(name, _)| name)
                .eq(["CLOCK", "ACTIVATION"])
        );
        assert_eq!(
            ManifestAuthorities::from_name("INDEXES_WRITE"),
            Some(ManifestAuthorities::INDEXES_WRITE)
        );
        for not_one in ["NONE", "ALL", "clock", "", "CLOCK "] {
            assert_eq!(ManifestAuthorities::from_name(not_one), None, "{not_one:?}");
        }
    }

    /// **A two-word line that is no verb falls back to its first word.** `list -u` is in the
    /// table, `list -x` is not, so `list -x` holds what `list` holds, and a first word that is no
    /// verb holds nothing.
    #[test]
    fn a_two_word_line_falls_back_to_its_first_word() {
        let all = Manifest {
            clock: true,
            network: true,
            ..NOTHING
        };
        let table = [
            VerbGrant {
                verb: Verb::new(b"list"),
                authorities: ManifestAuthorities::CLOCK,
            },
            VerbGrant {
                verb: Verb::new(b"list -u"),
                authorities: ManifestAuthorities::NETWORK,
            },
        ];
        let narrowed = |line: &[u8]| narrow_by_verb(&all, &table, Some(line));
        assert!(narrowed(b"list -u").network && !narrowed(b"list -u").clock);
        assert!(narrowed(b"list -x").clock && !narrowed(b"list -x").network);
        assert!(narrowed(b"list").clock);
        let stranger = narrowed(b"show -u");
        assert!(!stranger.clock && !stranger.network);
    }

    /// **An empty table grants nothing a verb chooses**, under any word and under none, as a
    /// table without the line's verb does; what no verb chooses stays as declared.
    #[test]
    fn an_empty_table_grants_nothing_a_verb_chooses() {
        let all = Manifest {
            clock: true,
            network: true,
            index_store: IndexStoreDeclaration::ReadWrite,
            reboot: true,
            ..NOTHING
        };
        for line in [None, Some(&b"list"[..]), Some(b"")] {
            let n = narrow_by_verb(&all, &[], line);
            assert_eq!(
                n,
                Manifest {
                    reboot: true,
                    ..NOTHING
                },
                "{line:?}"
            );
        }
    }

    /// **A verb is one or two words of at most sixteen bytes, one space between**, and each
    /// refusal names its rule; a space names its offset.
    #[test]
    fn a_verb_is_one_or_two_words_of_at_most_sixteen_bytes() {
        for accepted in [
            &b"a"[..],
            b"list",
            b"list -u",
            b"sixteen-bytes-ab",
            b"fifteen-byte -u",
        ] {
            assert_eq!(
                Verb::try_new(accepted).map(|v| v.as_bytes().to_vec()),
                Ok(accepted.to_vec())
            );
        }
        assert_eq!(Verb::try_new(b""), Err(VerbError::Empty));
        assert_eq!(Verb::try_new(b"seventeen-bytes-a"), Err(VerbError::TooLong));
        assert_eq!(Verb::try_new(&[b' '; 17]), Err(VerbError::TooLong));
        for (refused, offset) in [
            (&b" "[..], 0),
            (b" list", 0),
            (b"list ", 4),
            (b"list  -u", 5),
            (b"list -u -a", 7),
        ] {
            assert_eq!(
                Verb::try_new(refused),
                Err(VerbError::MisplacedSpace { offset }),
                "{refused:?}"
            );
            assert_eq!(Verb::try_from(refused), Verb::try_new(refused));
        }
    }
}
