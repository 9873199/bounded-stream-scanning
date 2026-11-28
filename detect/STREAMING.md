# Bounded stream scanning

`Detector.DetectStream` is a library-only entry point. It does not add or
change CLI flags.

## Modes and equivalence

`StreamModeContinuous` is the strict mode. It scans original file bytes and
guarantees the same findings as a one-shot scan of the same file with decoding
disabled, provided every rule passes validation.

A regexp rule is eligible only when all of the following are true:

- Its maximum match width is finite and no greater than `MaxMatchLength`.
- It cannot match the empty string.
- It contains no `*`, `+`, or `{n,}` construct that makes match width
  unbounded. (Go's regexp engine is RE2 and does not backtrack, but an
  unbounded match still needs unbounded carry.)
- It contains no line/text anchor or word-boundary assertion (`^`, `$`, `\A`,
  `\z`, `\b`, `\B`). Those require context that cannot be bounded without
  changing semantics.
- It has no `required` rules. Composite rules need cross-window association
  state. They are rejected rather than silently skipped.

Path-only rules are eligible. The detector must have `MaxDecodeDepth == 0` and
`MaxTargetMegaBytes == 0` in continuous mode. Otherwise `DetectStream` returns
`ErrStreamUnsupported` before reading input. `StreamRuleStatuses` exposes the
same validation result without reading a file.

`StreamModeWholeFile` is the explicit limited fallback. It uses the normal
one-shot detector, including decoding and required rules, and preserves the
codec's mapping back to the original encoded span. A file larger than
`MaxWholeFileBytes` fails with `ErrStreamLimit`; it is never silently
truncated, skipped, or reported as complete.

## Carry and file boundaries

Continuous mode retains at most:

```text
new read buffer
+ current line needed for reporting and line-targeted allowlists
+ max match width
+ configured right context
```

Each regexp rule has its own scan frontier. A rule may not consume bytes needed
by another rule. All buffers, frontier state, line counters, and dedupe state
are per file. A partial match at the end of one file cannot combine with bytes
from the next file.

The implementation records the half-open original byte interval
`[StartByte, EndByte)` for every content finding. Duplicate suppression is
keyed by `(file, rule, StartByte, EndByte)`, not secret text. The same secret
at two offsets remains two findings.

## Locations

`StartByte` and `EndByte` are authoritative and are never derived from the
redacted text. Line and column fields retain Gitleaks' existing byte-oriented
convention:

- Lines are separated by LF (`\n`).
- CR in CRLF remains a byte in the preceding line.
- Columns count bytes, not Unicode code points.
- Invalid UTF-8 bytes count individually.
- A final chunk without LF is a complete final line at EOF.

For decoded findings, `LocationPrecision` is `encoded-span`: the interval and
line/column describe the original encoded token, not a fabricated position of
the decoded secret's interior.

## Completion and reporting

`StreamStatusComplete` means the whole input was read and processed.
`StreamStatusPartial` is returned with a cancellation, reader error, or limit
error; any findings already emitted are retained, but they are not claimed to
be equivalent to a complete scan. `StreamStatusRejected` means validation
failed before input was read.

Stream findings are redacted by default. Set `DisableRedaction` only when the
caller explicitly wants raw secrets in the returned library objects.

## Evidence

`StreamStats.BytesRead` is the number of source bytes consumed.
`StreamStats.RegexBytes` is the total number of bytes presented to regexp
scans across rules and overlap windows. `PeakBufferBytes` is the largest
retained window and `PeakBufferCapacity` is its allocated capacity, excluding
returned findings.

For one rule and a read buffer at least as large as the carry window, total
regexp work is `BytesRead + O(BytesRead / BufferSize * (MaxMatchLength +
ContextBytes))`. Working memory is `O(BufferSize + MaxLineBytes +
MaxMatchLength + ContextBytes)`. Whole-file mode is bounded by
`MaxWholeFileBytes`.
