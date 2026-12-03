# The stranger cadence

The release's whole claim is that a stranger, given this repository and nothing else, can build
the crate and run its proofs from the README alone. A real agent runs that check on a
cadence, and the weekly `stranger cadence` job fails when the
last run is past 28 days.

What a run is:

1. Clone the repository fresh.
2. Follow the README and nothing else: build, test, and run the proofs.
   The README must name the build and test commands (with any feature a test target needs), the
   bare-metal build with `rustup target add`, the Kani install before the first `cargo kani`, how
   long the proofs take and how to run one harness, what a passing run prints that looks alarming,
   how to run and revert one falsification patch, and how to check the minimum Rust version.
   Each one it lacks is a finding.
3. Note every place the README lied, omitted, or assumed. Those are findings against the README,
   not against the stranger.
4. Record the date on the line below.

Last run: 2026-12-03

Result of that run, against `bab3044`: the README was enough to build, test and prove the crate
without reading a source file. The stranger passed 27 tests and 18 documentation tests, built the
crate for the three bare-metal targets and checked the minimum Rust version. It proved all six Kani
harnesses in 17 minutes 35 seconds at about 6.3 gigabytes of peak memory, on a machine busy with
other work. Each harness failed under its falsification patch, which the stranger then reverted. The
bare-metal targets, Rust 1.88 and Kani were already installed, so the run did not show whether the
install steps work.

It found six gaps, since fixed in the documentation without a change of behavior:

- no peak memory, and proof times that held only on an idle machine;
- no instructions for depending on the crate;
- an order of refusals for `ShortOptions::try_new` that the code does not follow;
- unclear refusals in `page_verb` and `verb_key`, which do not check the option word;
- no account of how `narrow_by_verb` reads a verb with an option;
- a slot number described as one past the highest slot before it, which it is not.
