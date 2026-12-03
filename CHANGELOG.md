# Changelog

Dates are UTC. One line per release, what changed and why, so a reader of the diff has the
sentence beside it.

## Unreleased

- First version.
- A verb is a `Verb`, held inline and checked by `Verb::try_new` and the `const` `Verb::new`,
  where it was a `&'static str`. `Manifest::check` and `Manifest::is_well_formed` take the verb
  table and refuse a repeated verb, an index write without the read, and an authority the
  manifest does not declare.
- `narrow_by_verb` keeps no verb-chosen field for an empty table, where it returned the manifest
  whole, so a damaged or missing table grants nothing.
- `OutputDeclaration::BytesAndDiagnostics` carries no slot: the stream always lands in
  `DIAGNOSTICS_SLOT`, and `diagnostics_slot` is a `const fn` answering it.
- The `verbs` module is private; each item has one path, at the crate root.
- `delegated_identity` is gone: it read an installer's protocol, not a grant declaration.
- The memory range is `minimum_pages` and `maximum_pages`, and `Manifest` fields `machine`,
  `share` and `indexes` are `machine_statistics`, `job_budget` and `index_store`.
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
  page. `page_verb` answers `None` for a slice that is not
  `program_argument_contract::PAGE_BYTES` long, where it read a shorter slice as far as it went.
- After the first stranger run, the documentation states how `ShortOptions::try_new`, `verb_key`,
  `page_verb` and `narrow_by_verb` treat the inputs they refuse or ignore, what the proofs cost and
  how to depend on the crate.
- `VERSION` is the pair 1.0, `1 << 16`, where it was 1, and its documentation lists every number it
  covers. A test pins each of them.

## BUGS

- The template's lag check guards the CI pin, not this file; a change that matters to a user of
  the crate belongs in a release line here.
