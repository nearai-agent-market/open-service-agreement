# Contributing

OSA is a working draft. The most useful help now is a comment on the [open issues](spec/osa-0.1.md#12-open-issues) or a report of a case that the format cannot express.

## Questions and proposals

Open an issue. Say which section of the specification it is about and give one concrete example: who the parties are, what they agreed, which documents they sign and where the format fails.

## Changes

1. Open an issue first for any change to a member, a type or a rule, so that the change can be discussed before the text is written.
2. A change to the format changes four things together: the specification, the JSON Schema, the examples and `CHANGELOG.md`.
3. Run the check before you open a pull request:

```bash
.venv/bin/python tools/verify.py
```

Fixes to wording, typos and broken links need no issue.

## Versions

The value of `spec_version` is inside every signed document. A change that makes an existing valid document invalid, or that changes the meaning of an existing member, needs a new `spec_version`. While the specification is a draft, such changes can also happen inside 0.1, and `CHANGELOG.md` lists them.

## Licence of contributions

By sending a contribution, you agree that it is under the [Apache License 2.0](LICENSE), the licence of this repository.
