# Changelog

All notable changes to this project are recorded here. The format follows
Keep a Changelog, and the project uses semantic versioning.

## [0.2.0] - 2026-12-22

### Changed

* The report shows only the first characters of a secret, at most a third of it
  and never more than four. It used to show four at the start and two at the
  end, which was most of a short password. Fingerprints stay the same.
* A value in a `.env` file is found without quotes around it, and so is a value
  in JSON, where the name has quotes of its own. A project that was clean with
  0.1.0 can have findings now.

* The last line of the report reads "8 findings in 1 file".

### Fixed

* A reference to another variable, such as `${DB_PASSWORD}`, is not reported as
  a secret any more.

## [0.1.0] - 2025

### Added

* First public release.
* Command line interface with `scan`, `rules`, and `version` subcommands.
* Rules for private keys, AWS keys, GitHub tokens, keys of Google, Slack,
  Stripe, SendGrid, npm and language model services, JSON web tokens,
  credentials in URLs, and hardcoded secrets.
* Shannon entropy detector for random-looking strings.
* Git history scanning that reads every unique blob once.
* Output in text, json, and SARIF.
* Allow markers, a `.leakhoundignore` file, and glob excludes for tuning.
* Secret masking and stable fingerprints in every report.
* A hook definition for scanning before a commit.
* Continuous integration across Python 3.9, 3.11, and 3.12.
