# Wire-Identity Trust Flagger

A Binary Ninja helper that flags privileged Windows IPC handlers (RPC, ALPC, COM/DCOM, WinRT, named pipe)
whose authorization decision trusts a *wire-supplied identity* while no impersonation of the caller reaches
the deciding path.

A service that decides "is the caller allowed to do this?" from a value the caller sent over the wire, a
PID or SID passed as a parameter, a `ClientPID` read from `RpcServerInqCallAttributes`, a
`GetNamedPipeClientProcessId` result, or a field pulled out of the request buffer, instead of impersonating
the caller so the kernel verifies the identity, is a confused deputy (CWE-807, CWE-290, CWE-441). This
plugin consumes a backward slice of the authorization-decision operand (produced by a reverse-engineering
workflow using Binary Ninja's data-flow analysis) and pairs the presence of a wire-identity source with the
absence of impersonation on that path, emitting one of three verdicts, or `indeterminate-truncated` when a
hard cap truncated data the verdict depends on.

The analysis core is pure Python and consumes structured facts only; it never parses raw bytes, so it can
also run headless outside Binary Ninja.

## Verdicts

| Verdict | Meaning |
| --- | --- |
| `wire-identity-trusted` | The decision operand traces to a wire-supplied identity and no impersonation reaches the decision site. This is the confused-deputy tell. |
| `impersonation-guarded` | A wire-supplied identity appears, but the caller is impersonated on the deciding path, so the decision runs against the kernel-verified caller. |
| `no-wire-identity` | The decision operand does not trace to a wire-supplied identity. |
| `indeterminate-truncated` | A hard cap truncated data the verdict depends on (a wire-supplied identity could sit past the slice cap, or an on-path impersonation past the site cap), so the call is withheld. See the warnings. |

Wire-identity sources recognized: `[in]` PID / SID / string / handle parameters, the
`RpcServerInqCallAttributes` `ClientPID`, a `GetNamedPipeClientProcessId` result, and request-buffer fields.
Local (trusted) sources recognized: an impersonated caller token, the server's own identity, a
kernel-verified identity, and compile-time constants.

## Installation

Install from the Binary Ninja Extension Manager (Plugins > Manage Extensions), or clone this repository into
your user plugins folder:

- Linux: `~/.binaryninja/plugins/`
- macOS: `~/Library/Application Support/Binary Ninja/plugins/`
- Windows: `%APPDATA%\Binary Ninja\plugins\`

No third-party Python packages are required.

## Usage

The commands are under the `Plugins > Wire-Identity Trust Flagger` menu.

- `Plugins > Wire-Identity Trust Flagger > Flag From Fact File...` reads a JSON fact file (a handler's
  backward-slice export) and produces the path-precise verdict. This is the primary command. The fact file
  is an object with `authz_slice` (the backward slice of the authorization-decision operand), an optional
  `authz_decision_site`, an optional `impersonation_sites` list, and optional `handler` / `handler_addr`
  labels. See "Fact-file format" below.
- `Plugins > Wire-Identity Trust Flagger > Screen Function for Wire-Identity Trust` is a coarse pre-filter
  on the current function. It classifies the function's call graph: it flags a function that calls a
  wire-source API (`RpcServerInqCallAttributes`, `I_RpcBindingInqLocalClientPID`,
  `GetNamedPipeClientProcessId`) and calls no client-impersonation API (the RPC, COM and named-pipe
  impersonation calls, and the ALPC `NtAlpcImpersonateClientOfPort`,
  `NtAlpcImpersonateClientContainerOfPort` and `NtImpersonateClientOfPort`). Use it to narrow a binary
  down to handlers worth slicing; feed a real backward slice through the fact-file command for a precise
  verdict.
- `Plugins > Wire-Identity Trust Flagger > Show Source-Kind Reference` lists the source kinds the flagger
  recognizes and how each is categorized.

Each command shows a Markdown report. When a handler address is known, the verdict is also written as a
comment at that address (see Settings).

### Fact-file format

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

Each `authz_slice` node names a value the decision operand depends on and its `source_kind` (any of the
recognized kinds, or a free-form string that is treated as unknown). Each `impersonation_sites` entry
reports a client-impersonation call and whether it lies on the deciding path (`on_path`). An impersonation
site with no `on_path` flag is treated as off-path, and a warning is recorded.

## Settings

Under `Settings > Wire-Identity Trust Flagger`:

- `wire_identity_trust.annotateHandler` (Annotate the handler): write the verdict as a comment at the
  handler address. Default on.
- `wire_identity_trust.onlyAnnotateFlagged` (Annotate only flagged handlers): write a comment only when the
  verdict is `wire-identity-trusted`; off also annotates every other verdict. Default off.

## How it works

The generic backward slice is the *input* primitive, produced by Binary Ninja's data-flow analysis. This
plugin is the *composition*: it classifies each slice node as a wire-supplied identity, a locally verified
identity, or unknown; it reads the impersonation sites supplied for the deciding path; and it emits the
named verdict only when a wire-supplied identity drives the decision and no impersonation reaches it. COM is
handled by the same rule: a COM handler that reads a wire identity but still impersonates on the deciding
path (for example via `CoImpersonateClient`) is reported as `impersonation-guarded`, not flagged.

## Limitations

- The plugin consumes facts it is given. The precision of the verdict is the precision of the supplied
  backward slice and impersonation-site list. A backward slice over-approximates data flow, so a node in the
  slice is treated as something the operand can depend on, not a proof that it always does.
- The in-view screen is a coarse pre-filter. It sees only the wire-source APIs that are visible in the
  call graph (`RpcServerInqCallAttributes`, `I_RpcBindingInqLocalClientPID`, `GetNamedPipeClientProcessId`)
  and cannot see `[in]` parameters or request-buffer fields, and it cannot prove which path an impersonation
  call lies on. A screen verdict is therefore capped at `low` confidence, its report and warnings say it
  came from the screen, and its handler comment reads `[wire-identity-trust] screen: ...`. Use the
  fact-file command for a path-precise result.
- The plugin reports a trust-boundary pattern worth review. It does not prove exploitability, and a
  confirmed finding still needs dynamic verification.
- Caps: a slice longer than 100000 nodes or more than 100000 impersonation sites is processed up to the cap,
  a warning is recorded, and the counts say "at least N"; data is never silently dropped. When the truncation
  could hide a wire source (a capped slice with no wire source seen) or an on-path impersonation (a capped
  site list behind a `wire-identity-trusted` call), the verdict is withheld as `indeterminate-truncated`.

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
spoofing. This plugin detects that pattern as a named artifact at the binary/IL layer: what it adds is the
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

Core line and branch coverage is held at or above 90 percent. Optional, opt-in environment variables:

| Variable | Effect |
| --- | --- |
| `WIRE_IDENTITY_TRUST_PERF` | Enable the opt-in clock-bound assertions in the fuzz suite. The work and all functional assertions run regardless. |
| `WIRE_IDENTITY_TRUST_SAMPLES` | Directory of real fact-file exports (`*.json`) to run the flagger over. Skipped when unset. |
| `BN_PYTHON_API` | Directory containing `binaryninja/` to check the stand-in API against a specific installation. Skipped when no installation is found. |

## License

MIT. Third-party notices:

- `.github/PROVENANCE.md` records that `.github/workflows/release.yml` is Vector 35's sample-plugin release
  workflow, reused unmodified under the MIT License.
- `tests/fake_binaryninja/PROVENANCE.md` records that the test stand-in repeats names, signatures and
  enumeration values of Vector 35's Binary Ninja Python API (MIT License). No API code is copied.

This project is not affiliated with or endorsed by Vector 35.

MIT, see [LICENSE](LICENSE).
