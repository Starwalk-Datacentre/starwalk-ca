# Governance

StarWalk CA is an open source project of [StarWalk Datacentre](https://starwalk.tech), released
under the [Apache License 2.0](LICENSE). This document says who decides what, and how that can
change.

## Roles

| Role | Who | What they do |
|---|---|---|
| **Users** | Anyone who runs StarWalk CA | Report bugs, ask questions, suggest features |
| **Contributors** | Anyone who opens an issue, a discussion or a pull request | Improve the code and the documentation, review others' work |
| **Maintainers** | The people in [MAINTAINERS.md](MAINTAINERS.md) | Review and merge pull requests, triage issues, cut releases, handle security reports, enforce the code of conduct |
| **Lead maintainer** | Named in [MAINTAINERS.md](MAINTAINERS.md) | Decides when maintainers cannot agree, and owns the project's direction |

## How decisions are made

- **Most changes** are decided in the pull request. A maintainer reviews it, and it is merged when
  CI is green and the review is done.
- **Changes in behaviour** start as an issue or a discussion, so the approach is agreed before code
  is written.
- **The compatibility contract** ([docs/rust/contract.md](docs/rust/contract.md)), the node
  protocol, the security model and the supported platforms change only with a maintainer's
  explicit agreement, written in the pull request.
- **Disagreements** are worked out in the open, in the issue or pull request. If maintainers still
  disagree, the lead maintainer decides and writes down why.

Decisions are made on the project's public channels. Security reports are the exception: they are
handled privately until a fix is out, as [SECURITY.md](SECURITY.md) describes.

## Becoming a maintainer

A contributor who has made sustained, careful contributions (code, reviews, documentation or
triage) over several months can be nominated by a maintainer. The existing maintainers agree on
it, and the change is made by a pull request to [MAINTAINERS.md](MAINTAINERS.md).

A maintainer can step back at any time and is then listed as emeritus. A maintainer who is
inactive for a year, or who breaks the code of conduct, can be moved to emeritus by the other
maintainers.

## Releases

Maintainers cut releases. Every release is a signed tag on `main`, built and signed by the
release workflow, never on a maintainer's machine. The steps are in
[CONTRIBUTING.md](CONTRIBUTING.md#releases), and how to check a release is in
[docs/verifying-releases.md](docs/verifying-releases.md).

Which versions get fixes is in the [security policy](SECURITY.md#supported-versions).

## Continuity

The repository, its releases and its container images belong to the StarWalk Datacentre GitHub
organization, not to a person. If a maintainer becomes unavailable, the organization's owners can
give another maintainer the access needed to keep the project running.

## Name and logo

The Apache License covers the code. It does not grant rights to the StarWalk name or logo
(section 6 of the licence). You may say that your work uses or is based on StarWalk CA. Please do
not use the name or logo in a way that suggests your fork or product is made or endorsed by
StarWalk Datacentre. To ask about using the name or logo, write to
[founder@starwalk.tech](mailto:founder@starwalk.tech).

## Changing this document

Changes to governance are made by pull request and need the agreement of the maintainers.
