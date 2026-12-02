//! **Authorities by verb**: a
//! program's manifest narrowed by the word a line gives after its name, so one program holds, per
//! line, only what that verb needs. A package manager's `list` reads the catalog; its `install`
//! also holds the installer and the network. The spawner holds each program's table, and a
//! program that carries its manifest as bytes carries the same list as a verb record.

use core::ops::{BitAnd, BitOr};

use crate::{IndexStoreDeclaration, Manifest, UnknownAuthorityBitsError};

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
    /// [`Manifest::machine`].
    pub const MACHINE: ManifestAuthorities = ManifestAuthorities(1 << 5);
    /// [`Manifest::share`].
    pub const SHARE: ManifestAuthorities = ManifestAuthorities(1 << 6);
    /// [`Manifest::installer`], and with it [`Manifest::console_input`], which has no bit of its
    /// own: a verb that names this keeps both, and a verb that does not keeps neither.
    pub const INSTALLER: ManifestAuthorities = ManifestAuthorities(1 << 7);
    /// [`Manifest::catalog`].
    pub const CATALOG: ManifestAuthorities = ManifestAuthorities(1 << 8);
    /// [`Manifest::indexes`], read only.
    pub const INDEXES: ManifestAuthorities = ManifestAuthorities(1 << 9);
    /// [`Manifest::indexes`], read and written: a package manager's update. Holds nothing without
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

/// **One verb and what it is granted**: a package manager's `list` reads the catalog and nothing
/// else; its `install` also holds the installer and the network. A list of these pairs is the
/// whole of a verb table, in the spawner's row for a program or in the manifest a program carries
/// as bytes, whose verb record is the same list.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub struct VerbGrant {
    /// The word, as typed after the program's name, or that word, one space and the word after
    /// it, for a verb whose option changes what it holds (`list -u`). At most [`MAXIMUM_VERB_BYTES`]
    /// bytes. [`narrow_by_verb`] tries the two words first and then the first alone.
    pub verb: &'static str,
    /// What a line with this verb is endowed with, of what the manifest declares.
    pub authorities: ManifestAuthorities,
}

/// The longest verb a verb table may hold, in bytes: a verb record a program carries gives each
/// sixteen.
pub const MAXIMUM_VERB_BYTES: usize = 16;

/// **A manifest narrowed by the verb a line used**, so one program can serve every verb: with an empty
/// `verbs` the manifest is returned as it is, and otherwise each field [`ManifestAuthorities`] names is kept only
/// when the manifest declares it and the verb's entry names it. A `verb` not in the table, or none,
/// keeps none of them: the program runs holding only what no verb chooses, and says what it takes.
///
/// So a package manager's `list` cannot reach the installer or the network, just as `watch` holds
/// exactly what `ps` holds when they are two programs. The shell calls this to plan and preview,
/// and the spawner to endow, each with the word it read from the same argv, so they agree.
///
/// Two fields follow a bit that is not their own:
///
/// - [`Manifest::console_input`] is kept exactly when [`ManifestAuthorities::INSTALLER`] is, since
///   the owner's yes to an install is the one thing read through it;
/// - [`Manifest::indexes`] is kept read and written only under both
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
    if verbs.is_empty() {
        return *m;
    }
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
        machine: m.machine && g.contains(ManifestAuthorities::MACHINE),
        share: m.share && g.contains(ManifestAuthorities::SHARE),
        installer: m.installer && g.contains(ManifestAuthorities::INSTALLER),
        catalog: m.catalog && g.contains(ManifestAuthorities::CATALOG),
        activation_directory: m.activation_directory && g.contains(ManifestAuthorities::ACTIVATION),
        // **Standard input rides with the installer**: the owner's yes at install is the one thing
        // read through it, so a verb that holds no installer reads nothing typed.
        console_input: m.console_input && g.contains(ManifestAuthorities::INSTALLER),
        indexes: match m.indexes {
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
/// [`MAXIMUM_VERB_BYTES`], or one that holds a space itself. [`page_verb`] reads its two words off an
/// argument page, and a planner that reads them off a command line calls this with the same two.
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

/// **The approval a delegated line asks to act within** (a scripted install is granted only
/// what the owner's approval file allows): the word after `--within` on the argument page,
/// copied into `out`, its length returned. The name is one component of a store path, so it is
/// `None` when the line says no `--within` and when the name:
///
/// - is empty, or longer than thirty-two bytes, which is the store's component bound;
/// - holds a space, a slash (`/`) or a NUL (null) byte;
/// - is exactly `.` or `..`.
///
/// The progenitor reads this when it places the installer endpoint, and the badge
/// carries the approval the name is stored under; `jig` reads its own copy of the same words to
/// know that its check is the progenitor's.
///
/// ```
/// use grant_contract::delegated_identity;
/// let mut page = [0u8; program_argument_contract::PAGE_BYTES];
/// let mut builder = program_argument_contract::PageBuilder::new(&mut page);
/// for word in ["jig", "install", "--within", "lab-runner", "greeting"] {
///     builder.push(word.as_bytes()).unwrap();
/// }
/// builder.finish().unwrap();
/// let mut out = [0u8; 32];
/// let n = delegated_identity(&page, &mut out).unwrap();
/// assert_eq!(&out[..n], b"lab-runner");
/// ```
pub fn delegated_identity(page: &[u8], out: &mut [u8; 32]) -> Option<usize> {
    let arguments = parse(page)?;
    let mut words = arguments.iter().skip(1);
    while let Some(word) = words.next() {
        if word == b"--within" {
            let name = words.next()?;
            if !is_one_component_name(name) {
                return None;
            }
            out[..name.len()].copy_from_slice(name);
            return Some(name.len());
        }
    }
    None
}

/// Whether `name` may stand as one component of a store path: at most thirty-two bytes, neither
/// empty nor `.` nor `..`, and holding no space, slash or NUL byte.
fn is_one_component_name(name: &[u8]) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name != b"."
        && name != b".."
        && !name.iter().any(|&byte| matches!(byte, b' ' | b'/' | 0))
}

/// **The verb on an argument page**: its `argv[1]`, and `argv[2]` after a space when both fit,
/// as the program will read them. A planner that assembles the page from a line reads the verb off
/// the same page, which is what the spawner holds; `None` for a page that does not parse, has one
/// word, or whose second is longer than [`MAXIMUM_VERB_BYTES`] or holds a space.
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
        machine: false,
        share: false,
        reboot: false,
        sync: false,
        installer: false,
        catalog: false,
        indexes: IndexStoreDeclaration::Forbidden,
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

    /// **A page's verb fits the key buffer, and an empty word is no verb.** The shell's reading
    /// caps a word at [`MAXIMUM_VERB_BYTES`] before it reaches [`verb_key`], but the progenitor reads the
    /// page, where an argument may be any length: one byte too long would overrun `out`.
    #[test]
    fn a_page_verb_is_bounded_and_never_empty() {
        let read = |words: &[&[u8]]| {
            let page = page(words);
            let mut out = [0u8; MAXIMUM_VERB_BYTES];
            page_verb(&page, &mut out).map(<[u8]>::to_vec)
        };
        assert_eq!(
            read(&[b"jig", b"sixteen-bytes-ab"]),
            Some(b"sixteen-bytes-ab".to_vec())
        );
        assert_eq!(read(&[b"jig", b"seventeen-bytes-a"]), None);
        assert_eq!(read(&[b"jig", b"", b"-u"]), None);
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
            machine: true,
            share: true,
            installer: true,
            catalog: true,
            indexes: IndexStoreDeclaration::ReadWrite,
            activation_directory: true,
            console_input: true,
            ..NOTHING
        };
        let one = |verb: &'static str, authorities| VerbGrant { verb, authorities };
        let table = [
            one("a", ManifestAuthorities::CLOCK),
            one("b", ManifestAuthorities::CONFIGURATION),
            one("c", ManifestAuthorities::ENTROPY),
            one("d", ManifestAuthorities::NETWORK),
            one("e", ManifestAuthorities::DOMAIN),
            one("f", ManifestAuthorities::MACHINE),
            one("g", ManifestAuthorities::SHARE),
            one("h", ManifestAuthorities::INSTALLER),
            one("i", ManifestAuthorities::CATALOG),
            one("j", ManifestAuthorities::INDEXES),
            one(
                "k",
                ManifestAuthorities::INDEXES.union(ManifestAuthorities::INDEXES_WRITE),
            ),
            one("l", ManifestAuthorities::ACTIVATION),
        ];
        for v in &table {
            let n = narrow_by_verb(&all, &table, Some(v.verb.as_bytes()));
            let held = [
                n.clock,
                n.configuration,
                n.entropy,
                n.network,
                n.domain,
                n.machine,
                n.share,
                n.installer,
                n.catalog,
                n.indexes != IndexStoreDeclaration::Forbidden,
                n.indexes == IndexStoreDeclaration::ReadWrite,
                n.activation_directory,
            ];
            let bits = held
                .iter()
                .enumerate()
                .filter(|(_, h)| **h)
                .fold(0u16, |b, (i, _)| b | 1 << i);
            assert_eq!(bits, v.authorities.bits(), "verb {}", v.verb);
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

    /// **The approval a line acts within is a store name**: the word after `--within`, at most the
    /// store's thirty-two byte component, so thirty-two is a name and thirty-three is refused
    /// whole; a line that says no `--within` names none.
    #[test]
    fn a_delegated_line_names_an_approval_of_at_most_thirty_two_bytes() {
        let named = |words: &[&[u8]], out: &mut [u8; 32]| delegated_identity(&page(words), out);
        let mut out = [0u8; 32];
        assert_eq!(
            named(
                &[b"jig", b"install", b"--within", b"lab-runner", b"greeting"],
                &mut out
            ),
            Some(10)
        );
        assert_eq!(&out[..10], b"lab-runner");
        let at_the_bound = [b'n'; 32];
        assert_eq!(
            named(&[b"jig", b"install", b"--within", &at_the_bound], &mut out),
            Some(32)
        );
        let past_it = [b'n'; 33];
        assert_eq!(
            named(&[b"jig", b"install", b"--within", &past_it], &mut out),
            None
        );
        assert_eq!(named(&[b"jig", b"install", b"greeting"], &mut out), None);
    }

    /// **An approval name is one store path component**: a name that is empty, holds a space, a
    /// slash or a NUL byte, or is exactly `.` or `..`, is refused, and the bytes in `out` are left
    /// as they were. A name that only starts with a dot, or holds two dots among other bytes, is a
    /// name.
    #[test]
    fn an_approval_name_that_is_not_one_component_is_refused() {
        let named = |name: &[u8], out: &mut [u8; 32]| {
            delegated_identity(&page(&[b"jig", b"install", b"--within", name]), out)
        };
        for refused in [
            &b""[..],
            b"a b",
            b"/",
            b"a/b",
            b"lab-runner/",
            b"/lab-runner",
            b"\0",
            b"a\0b",
            b"lab-runner\0",
            b".",
            b"..",
        ] {
            let mut out = [0xa5u8; 32];
            assert_eq!(named(refused, &mut out), None, "{refused:?}");
            assert_eq!(out, [0xa5u8; 32], "{refused:?}");
        }
        for accepted in [
            &b"lab-runner"[..],
            b".hidden",
            b"...",
            b"a..b",
            b"..a",
            b"a.",
        ] {
            let mut out = [0u8; 32];
            assert_eq!(
                named(accepted, &mut out),
                Some(accepted.len()),
                "{accepted:?}"
            );
            assert_eq!(&out[..accepted.len()], accepted);
        }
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
                verb: "list",
                authorities: ManifestAuthorities::CLOCK,
            },
            VerbGrant {
                verb: "list -u",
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
}
