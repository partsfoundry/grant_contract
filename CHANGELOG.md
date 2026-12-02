# Changelog

Dates are UTC. One line per release, what changed and why, so a reader of the diff has the
sentence beside it.

## Unreleased

- First version.
- An approval name is now refused when it holds a slash, a NUL (null) byte, or is `.` or `..`.
  `delegated_identity` answers `None` for such a name. It already did so for an empty name, a name
  with a space and a name longer than thirty-two bytes.
- `ShortOptions::try_new` answers a `Result` whose `ShortOptionsError` names the rule the letters
  break and the offset of the letter, where it answered `None`. A new `Manifest::check` answers
  a `ManifestError` naming the rule a manifest breaks, and `Manifest::is_well_formed` answers
  whether it found none.
- `Manifest::check` refuses a manifest whose memory grant asks for a minimum above its maximum,
  since no budget satisfies it.
- Every type derives `Hash`. `ManifestAuthorities` gains `intersection`, `difference`,
  `is_empty`, `iter_names`, `from_name`, the `|` and `&` operators, `Default` as the empty set and
  `TryFrom<u16>`, and `ShortOptions` gains `TryFrom<&[u8]>`, so a caller can narrow and convert
  without reaching for the bits.
- `OutputDeclaration::is_byte_stream` is a `const fn`.
- The README is the crate page, and every public function that refuses or converts carries an
  example. The documentation names what a spawner, a planner or a shell does rather than
  programs outside this repository.
- The package holds the source, the README, the changelog and the licenses, and nothing else.
- `program_argument_contract` moves to its release-review revision, whose parser reads exactly one
  page. `page_verb` and `delegated_identity` answer `None` for a slice that is not
  `program_argument_contract::PAGE_BYTES` long, where they read a shorter slice as far as it went.

## BUGS

- The template's lag check guards the CI pin, not this file; a change that matters to a user of
  the crate belongs in a release line here.
