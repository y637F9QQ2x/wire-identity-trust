# Wire-Identity Trust Flagger

Wire-Identity Trust Flagger reads a JSON fact file for one Windows IPC handler (the backward slice of its
authorization-decision operand and the client-impersonation calls it makes) and reports, from those
supplied facts, whether the decision trusts an identity the caller sent. The result is one verdict per handler, shown as a Markdown
report and, when the handler address is known, written as a comment at that address.

The pattern is a confused deputy (CWE-807, CWE-290, CWE-441). A server decides whether a caller may do
something from a value the caller controls, such as a PID passed as a parameter, and does not impersonate
the caller first, so the kernel never verifies who is calling. This README calls such a value a
*wire-supplied identity*, and an API that returns one (for example `RpcServerInqCallAttributes`, whose
`ClientPID` names the calling process) a *wire-source API*. A client PID is counted as wire-supplied
because a process id is a weak identity (it names a process, not the caller's security context), not
because every transport lets the caller choose it: on some transports the RPC runtime fills it in. Its
lower severity (3, below) reflects that.

The flagger combines two facts from the input: whether any slice node is a wire-supplied identity, and
whether an impersonation call lies on the deciding path. It reports one of three verdicts, or
`indeterminate-truncated` when a hard cap cut off data the verdict depends on. The analysis core is pure
Python and reads only these structured facts, never raw bytes, so it also runs headless outside Binary
Ninja.

## Verdicts

| Verdict | Meaning |
| --- | --- |
| `wire-identity-trusted` | The decision operand traces to a wire-supplied identity and no impersonation call lies on the deciding path. Only this verdict carries the CWE ids. |
| `impersonation-guarded` | A wire-supplied identity appears, but the facts mark an impersonation call on the deciding path, so the decision is taken to run against the kernel-verified caller. |
| `no-wire-identity` | The decision operand does not trace to a wire-supplied identity. |
| `indeterminate-truncated` | A hard cap cut off data the verdict depends on (a wire-supplied identity could sit past the slice cap, or an on-path impersonation past the site cap), so the verdict is withheld. The warnings name the cap. |

Each verdict comes with a confidence. `wire-identity-trusted` is `high` when its strongest wire-supplied
identity has severity 4 or 5 and the decision site is known, `medium` at severity 3 or above otherwise, and
`low` below that. `impersonation-guarded` is `medium`, `no-wire-identity` is `n/a` and
`indeterminate-truncated` is `indeterminate`.

Recognized source kinds (`Show Source-Kind Reference` prints these kinds with a one-sentence meaning each):

| Source kind | Category | Severity | Value |
| --- | --- | --- | --- |
| `buffer_field` | wire | 5 | a field read out of the request buffer |
| `in_sid` | wire | 5 | an `[in]` SID parameter |
| `in_pid` | wire | 4 | an `[in]` process-id parameter |
| `named_pipe_client_pid` | wire | 4 | a `GetNamedPipeClientProcessId` result |
| `client_pid` | wire | 3 | the `RpcServerInqCallAttributes` `ClientPID` or the `I_RpcBindingInqLocalClientPID` result |
| `in_string` | wire | 3 | an `[in]` string parameter (a name, path or account) |
| `in_handle` | wire | 2 | an `[in]` handle parameter |
| `constant` | local | 0 | a compile-time constant |
| `impersonation_token` | local | 0 | a token obtained after impersonating the caller |
| `kernel_verified` | local | 0 | an identity the kernel verified for this call |
| `local_var` | local | 0 | a value computed locally without caller input |
| `server_identity` | local | 0 | the server's own PID or SID |

Case and punctuation are ignored when a kind is matched, and some aliases are accepted (for example `pid`
for `in_pid` or `buffer` for `buffer_field`). Any other string counts as unknown: neither wire-supplied nor
local.

## Installation

Install from the Binary Ninja Extension Manager (Plugins > Manage Extensions), or clone this repository into
your user plugins folder:

- Linux: `~/.binaryninja/plugins/`
- macOS: `~/Library/Application Support/Binary Ninja/plugins/`
- Windows: `%APPDATA%\Binary Ninja\plugins\`

No third-party Python packages are required.

## Usage

The commands are under the `Plugins > Wire-Identity Trust Flagger` menu.

- `Plugins > Wire-Identity Trust Flagger > Flag From Fact File...` asks for a JSON fact file and reports the
  verdict for the handler it describes. This is the primary command; the format is under "Fact-file
  format" below.
- `Plugins > Wire-Identity Trust Flagger > Screen Function for Wire-Identity Trust` checks which APIs the
  current function calls directly. A function that calls a wire-source API and no client-impersonation API
  is reported as `wire-identity-trusted`; any impersonation call is counted as on the deciding path. The
  screen does not look at how the returned value is used, so its result is the same as an import
  cross-reference of the wire-source APIs split by whether the function also calls an impersonation API.
  Use it to pick the handlers worth slicing, then run the fact-file command on a backward slice of each.
- `Plugins > Wire-Identity Trust Flagger > Show Source-Kind Reference` lists the recognized source kinds
  with their category and severity.

Each command shows a Markdown report. The flag and screen commands also write the verdict as a comment at
the handler address when it is known (see Settings).

### Fact-file format

Build the backward slice with any data-flow tool (for example Mole or Tanto) or from your own MLIL-SSA
walk, and write it in this form:

```json
{
  "handler": "ExampleSvc::QueryProcess",
  "handler_addr": 4198400,
  "authz_decision_site": {"node": "owner_check", "addr": 4198528},
  "authz_slice": [
    {"node": "pid_arg", "source_kind": "in_pid", "addr": 4198432},
    {"node": "owner_check", "source_kind": "local_var", "decision": true, "addr": 4198528}
  ],
  "impersonation_sites": [
    {"api": "RpcImpersonateClient", "addr": 4199936, "on_path": false}
  ]
}
```

`authz_slice` holds the slice; the other keys are optional. Each slice node names a value the decision operand
depends on and gives its `source_kind`. The decision site is `authz_decision_site` when present, else the node
marked `"decision": true`, else the first node. Each `impersonation_sites` entry names a client-impersonation
call and says in `on_path` whether it lies on the deciding path; the plugin takes that flag as given and
accepts any API name there. An entry without `on_path` is treated as off-path, and a warning is recorded.

## Settings

Under `Settings > Wire-Identity Trust Flagger`:

- `wire_identity_trust.annotateHandler` (Annotate the handler): write the verdict as a comment at the
  handler address. Default on.
- `wire_identity_trust.onlyAnnotateFlagged` (Annotate only flagged handlers): write a comment only when the
  verdict is `wire-identity-trusted`; when off, every verdict is written. Default off.

## How it works

Each slice node is classified by its source kind as wire-supplied, local or unknown. With no wire-supplied
identity the verdict is `no-wire-identity`. Otherwise an impersonation site with `on_path` set gives
`impersonation-guarded`, and its absence gives `wire-identity-trusted`. Two checks then account for the caps:
a truncated slice turns `no-wire-identity` into `indeterminate-truncated`, because a wire-supplied identity
could be among the dropped nodes, and a truncated impersonation-site list does the same to
`wire-identity-trusted`, because an on-path impersonation could be among the dropped sites. The other verdicts
stand, since the missing data cannot remove a wire-supplied identity or an on-path impersonation already seen.

The screen builds the same kind of fact table from the current function's callees. Its wire-source APIs
are `RpcServerInqCallAttributes` (with its `A`, `W` and `Ex` forms), `I_RpcBindingInqLocalClientPID` and
`GetNamedPipeClientProcessId`. Its impersonation APIs are `RpcImpersonateClient`, `RpcImpersonateClient2`,
`RpcImpersonateClientContainer`, `CoImpersonateClient`, `ImpersonateClient`, `ImpersonateNamedPipeClient`,
`ImpersonateLoggedOnUser`, `ImpersonateSecurityContext`, and the ALPC `NtAlpcImpersonateClientOfPort`,
`NtAlpcImpersonateClientContainerOfPort` and `NtImpersonateClientOfPort` with their `Zw` forms. Import
decoration (`__imp_` prefixes, `@N` suffixes, `Class::` qualifiers) is stripped before matching. The
decision site is the function entry, and a `high` or `medium` confidence is lowered to `low`.

## Limitations

- A verdict is only as precise as the supplied backward slice and impersonation-site list. A backward slice
  over-approximates data flow, so a node in it is something the operand can depend on, not proof that it
  always does.
- The screen cannot see `[in]` parameters or request-buffer fields, and it cannot tell which path an
  impersonation call lies on. A handler that calls a wire-source API and impersonates only on another path is
  therefore reported as `impersonation-guarded`, and a screen `no-wire-identity` only means no wire-source API
  call was found. Screen reports and warnings say they came from the screen, and the handler comment reads
  `[wire-identity-trust] screen: ...`.
- The screen sees only the function's direct callees. An impersonation made inside a helper the function
  calls is not seen, so such a function is still reported as `wire-identity-trusted`. On real Windows
  service DLLs this happened for a few of the screen's `wire-identity-trusted` rows.
- The screen does not check whether a wire-source result reaches an authorization decision. On real
  Windows service DLLs many screen `wire-identity-trusted` rows were functions that compare a caller-passed
  PID against the RPC client PID (the verification itself), only store or log the PID, or read other call
  attributes such as the protocol sequence. Treat every screen row, and its CWE ids, as a candidate to
  slice with the fact-file command.
- A `wire-identity-trusted` verdict marks a handler to test. It does not prove the handler is exploitable.
- Measured so far only through the screen, on x64 Windows binaries; the fact-file command has not
  been run on real slices, and other architectures are untested. On those files the screen's rows were
  the same function list that an import cross-reference of the wire-source APIs gives.
- Caps: a slice longer than 100000 nodes or more than 100000 impersonation sites is processed up to the cap, a
  warning is recorded, and the counts say "at least N"; data is never silently dropped. When the truncation
  could hide a wire-supplied identity (a capped slice with no wire-supplied identity seen) or an on-path
  impersonation (a capped site list behind a `wire-identity-trusted` verdict), the verdict is withheld as
  `indeterminate-truncated`.

## Prior art

Static analysis of Windows RPC/COM trust boundaries and generic data-flow slicing are well-explored areas.
This plugin builds on the public Microsoft Learn API documentation (`RpcServerInqCallAttributes`,
`RpcImpersonateClient`, `GetNamedPipeClientProcessId`, `AccessCheck`) and the public CWE weakness
definitions, and credits the following related work:

- NtObjectManager / NtApiDotNet (sandbox-attacksurface-analysis-tools), James Forshaw (Google Project
  Zero), Apache-2.0: offline PE parsing and live enumeration of RPC servers; reports security-callback and
  security-descriptor presence and can model access checks.
  https://github.com/googleprojectzero/sandbox-attacksurface-analysis-tools
- symrpc, Mounir Elgharabawy, Apache-2.0: angr symbolic execution of RPC security callbacks to report which
  clients are allowed, modelling the registration-time access check.
  https://github.com/mounir-khaled/symrpc
- RPC Investigator, Trail of Bits, Apache-2.0: a Windows GUI over NtApiDotNet that enumerates RPC servers
  from PE files and processes and generates clients.
  https://github.com/trailofbits/RpcInvestigator
- Tanto, Vector 35, MIT: function slicing and control-flow-dependence variable slices, a generic slicing
  primitive. https://github.com/Vector35/tanto
- Mole, Cyber Defence Campus, Apache-2.0: Binary Ninja static backward slicing of MLIL-SSA variables between
  user-defined sources and sinks, a generic source-to-sink primitive.
  https://github.com/cyber-defence-campus/mole
- CWE-807 (Reliance on Untrusted Inputs in a Security Decision), CWE-290 (Authentication Bypass by
  Spoofing) and CWE-441 (Unintended Proxy or Confused Deputy), MITRE, public domain: the weakness
  definitions this plugin operationalizes at the binary/IL layer.
  https://cwe.mitre.org/data/definitions/807.html

The concept of a weak PID/SID identity signal and the RPC/COM confused-deputy pattern is public research,
notably writeups by James Forshaw / Google Project Zero on Windows identity trust and named-pipe client PID
spoofing. This plugin reports that pattern as a named verdict over supplied binary/IL facts: what it adds is the
pairing of a wire-identity source in a supplied backward slice with the absence of an on-path impersonation,
reported as one verdict per handler.

No code from these projects is used; this implementation follows the public Microsoft Learn API and CWE
documentation and consumes only supplied analysis facts. This project is not affiliated with or endorsed by
any of them. The companion plugin Impersonation Discipline Verdict covers the reciprocal case (impersonation
present but mishandled); the two are disjoint and share no verdict value.

## Development

Run the tests the way CI does, under CPython 3.10 to 3.13:

```
python -m pip install pytest "coverage[toml]"
python -m coverage run -m pytest tests/ -v
python -m coverage report
```

Core line and branch coverage is held at or above 90 percent. Optional environment variables:

| Variable | Effect |
| --- | --- |
| `WIRE_IDENTITY_TRUST_PERF` | Enable the opt-in clock-bound assertions in the fuzz suite. The work and all functional assertions run regardless. |
| `WIRE_IDENTITY_TRUST_SAMPLES` | Directory of real fact-file exports (`*.json`) to run the flagger over. Skipped when unset. |
| `BN_PYTHON_API` | Directory containing `binaryninja/` to check the stand-in API against a specific installation. Skipped when no installation is found. |

## License

Third-party notices:

- `.github/PROVENANCE.md` records that `.github/workflows/release.yml` is Vector 35's sample-plugin release
  workflow, reused unmodified under the MIT License.
- `tests/fake_binaryninja/PROVENANCE.md` records that the test stand-in repeats names, signatures and
  enumeration values of Vector 35's Binary Ninja Python API (MIT License). No API code is copied.

This project is not affiliated with or endorsed by Vector 35.

MIT, see [LICENSE](LICENSE).
