# Plugin ABI v1 (contract notes)

The machine-readable side of this contract lives in
`proto/cyberstrike/v1/plugin.proto`. The concrete C header and loader arrive
with the Ghost/Workhorse implementation (M2).

## Compatibility

- Downward compatible with the classic Beacon API subset used by public COFF
  BOFs (argument packing, output helpers, data/API resolution).
- Upward structured output via `StructuredEmit` (schema id + payload + taint
  level). New modules should return typed data instead of console text.
- Every invocation is a transient: load, execute, capture output, zero the
  module's pages, unload.

## Invocation contract

1. The kernel passes a parameter block, a cancellation token and a deadline.
2. A plugin must only use its own arena; it must not touch kernel state.
3. On fault the loader catches the exception, cleans residual memory and
   returns `SEMANTIC_ERROR_CODE_PLUGIN_CRASHED`; a bad third-party BOF must never
   take down the beacon process.
4. On normal return, the loader zeroizes parameter and module memory, then
   reports a `PluginOutcome`.
5. Unrecognized output is attached as `unparsed_excerpt` with taint metadata;
   it is never silently discarded.
