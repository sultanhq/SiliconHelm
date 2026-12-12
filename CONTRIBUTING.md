# Contributing to SiliconHelm

Contributions are welcome. Discuss major changes in an issue or draft pull request. Use feature branches, keep changes focused and explain the problem, approach, risks and verification steps.

## Development

1. Use Linux, Python 3.9+ and a curses-capable terminal.
2. Run `python3 -m unittest discover -v` from the checkout.
3. Add regression tests for behaviour changes, with Arrange, Act and Assert comments. Use synthetic fixtures and mock privileged operations. Automated tests must not modify real firmware, fans or hardware settings.
4. Document platform limitations, dependencies and error behaviour. Check navigation changes in a real terminal.

For native parser validation, use the read-only acceptance test in the README. A successful parse or option match is not a verified write identity. Do not introduce live firmware writes without independent identity, applicability and recovery validation and explicit maintainer review.

## Source and data

Submit only material you have the right to contribute. By submitting a contribution for inclusion, you agree to license it under GPL-3.0-or-later unless a separately documented compatible licence is explicitly accepted by the maintainer. Preserve copyright and licence notices and identify third-party code and its source. Do not submit proprietary tools or private firmware exports; use sanitised or synthetic test data.

See [LICENSE](LICENSE), [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) and [SECURITY.md](SECURITY.md).
