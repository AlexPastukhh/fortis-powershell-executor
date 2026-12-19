# Windows Executor — owner-only API and Machine ASK V1

The owner-only protocol remains unchanged. The separate machine API is
**active in live ASK-only V1** (2026-11-18 Get-Date/Reject E2E); the source
launcher still requires an explicit protected opt-in on a **new install**.
See [Machine ASK V1](MACHINE-ASK-V1.md) for the existing machine wire
contract, not a second copy of it. Dynamic per-command ASK/ALLOW is
**planned only** in [Executor backlog](BACKLOG-IMPROVEMENTS.md#executor-dynamic-ask).

- Owner-managed Windows bind: 127.0.0.1:10443; Gateway uses
  https://host.docker.internal:10443 with the existing server identity.
- Mandatory TLS client certificate and independent Bearer credential.
- GET /owner-shell/v1/capabilities and /owner-shell/v1/results/<UUID>.
- POST /owner-shell/v1/execute accepts exactly command and requestId.
- Idempotency-Key must equal requestId. UUID binds the exact command digest.
- Command limit 8192 UTF-8 bytes, timeout 60 seconds, output bound 65536 bytes
  for each stdout/stderr stream. One PowerShell 5.1 process, no profile/stdin.
- Durable reserve before launch. Same UUID never launches a second execution;
  different content under that UUID is a conflict. UNCERTAIN/DISPATCHED blocks
  another effect on that receipt store until reviewed recovery.
- Nonzero exit is not proof that no side effect occurred.

The current Windows process has its user's ordinary permissions; this is not
a sandbox. The API itself cannot independently prove human approval.
Keep its TLS client key and bearer away from Repo machine callers.
Full Windows session/TLS/receipt/restart acceptance is separate from offline CI.
Gateway owner-session/Host/Origin/CSRF checks remain owned by fortis-approvals.

## Typed release handoff (local source candidate, not installed)

An explicit protected ReleaseHTTPBinding enables only
`POST /release-handoff/v1/accept`,
`POST /release-handoff/v1/release`,
`GET /release-handoff/v1/status/<actionId>` and
`GET /release-handoff/v1/by-release/<releaseId>`, passive readiness/evidence
GETs and exact original recovery POST.
No existing owner/machine bearer or proof key may be reused. Without a
binding these routes are absent; protected startup requires explicit opt-in
and a separately provisioned existing owner-private host profile/ledger.

The POST envelope is exactly job and proof, Idempotency-Key = actionId.
The closed v1 job currently permits CHECK on the exact Fortis pilot repo,
binding releaseId, actionId, sourceSha, manifestDigest, controllerSha256,
and expectedPhase NORMAL. No caller path, argv or command. Separate
accept/release proofs use one approval identity and job digest, a
release-only audience, exact owner/actor/admission digest and <=60s
validity. HELD is a durable acceptance, RELEASED is a committed release
signal, DISPATCHED is one durable claim by a trusted local consumer; it
does not prove a launch or controller effect. An expired or denied
claim stops before effect. A second unresolved action is denied; an action replacement requires
independently proven unused original state and an exact new binding.
The release receipt DB is separate from shell receipts. Exact readback
is passive, scoped and stable across reopening; an ambiguous claim is
never re-claimed. HELD reapproval is exact; a replacement requires the
original unused proof and fresh authorization. Original Pending settlement
and explicit original resume are not a second CHECK launch.

The protected host composition requires an existing owner-private v2 profile,
materials, dedicated proof key/bearer, release ledger and host.lock under
the fixed owner root. Both ledgers use the same existing-only guard.
The original legacy ledger has pinned native file identity, initial SHA256
and verified receipt history; it is never created or repaired at startup.
In ordinary mode, the existing owner-private shell-continuity.jsonl records
HMAC-linked exact logical receipt/binding deltas and before/after byte pins.
PENDING precedes SQLite commit; only exact original before/after readback
can settle loss of the acknowledgement. No arbitrary re-pin or replacement DB.
The release ledger retains key epoch v1 and additionally pins native file
identity and its logical instance UUID. An old schema, missing/replaced
file, inconsistent history or unresolved effect cannot authorize a new
effect. There is no automatic migration or re-enrollment. This is not
external anti-rollback protection of a coherently restored database.

The existing launcher selects protected mode only by explicit owner choice
(or explicit switch). When the protected root exists, cancel/noninteractive
startup must not silently fall back to legacy writes. The stock controller
owns CHECK and inherits the native share-none host.lock handle; manual stock
writers use the same exclusion and verify both ledgers. Manual stock release
actions use the read-only `--manual-admission` guard, which verifies the exact
pinned controller bytes and private ACL. Stock owner maintenance cleanup uses
`--maintenance-admission` under the same host/controller exclusion: it keeps
profile, ledger, preparation, delivery, legacy and shell-conflict checks, but
does not require the evolving source controller file or ACL to match the
release profile pin. The explicit ordinary mode keeps generic owner/machine writes available in
NORMAL under existing policy, host lease, live scoped holds and ledger guard.
Conflicting ingress is denied during maintenance. Scoped status remains
available; fixture-status-only reports oneShot=false.
The local continuation candidate treats CHECK_SEALED without delivery
history as unresolved; seal and initial history are committed atomically.
A unique durable RESERVED phase gate is bound to the exact pending action
before stock dispatch. Stock v2 records AUTHORIZED_BEFORE_EFFECT, then the durable original
attempt/pending anchor before EFFECT_ADMITTED; refusal stays separate. Original RESERVED/declined plus
unchanged predecessor under the native lease proves unused/refused after
restart or lost ACK. Missing/changed gates and effect-admitted ambiguity
remain unresolved; neither missing receipt nor parent exit proves no
effect. Changed original receipt observation wakes bounded readback, not
retry. Explicit exceptional resume may select the unique durable unfinished
original with ResumeOriginal current; ambiguous selection is denied.
Ordinary RETURNED_RECOVERY_HOLD is a terminal delivery result, not NORMAL
or Installed, and neither original hold is released by it.

Existing PREPARING/PREPARED recovery uses the retained exact controller
record and current separate owner prepare_ordinary ALLOW. Windows-first
offline material settlement is limited to original exact publication under
host/stock locks and can run without the Gateway loader. Strict loader and
conflict STOP are unchanged. Initial registered-Desired resource production is now a local candidate:
profile preparationMode=automatic selects stock PrepareRegisteredOrdinary
under the shared lease; retained-only is the historical fixture mode.
ResumeOriginal preparation selects the unique original retained preparation
or resource prefix. Changed original controller pins block unresolved
attempts; completed historical readback uses exact retained records and
scoped receipts, not a new controller launch.

Explicit profile phaseMode=portal consumes the separate frozen phase
decisions; fixture-console preserves the bounded disposable prompt route.
Explicit shellMode=ordinary requires existing shell-continuity.jsonl.
The generic runner attaches the inert start-gated PowerShell process to a
named Windows Job Object before releasing its command, persists original
PID/creation time and observes child lifetime, including after parent exit.
This is not a sandbox and does not prove arbitrary daemon quiescence. Stock
preflight checks actual paired resource/volume holders and Docker exec
effects. Unknown/missing observations, active descendants, unresolved
receipt or changed history deny release; scoped owner diagnostics identify
known conflict without command/output/credential disclosure. Automatic
NORMAL re-entry uses live union holds and same ledger continuity, not
manual disabling or replacement DB. No unrelated global cleanup or kill.
Native Windows identity, detached/daemon negatives, live hold admission
and actual re-entry remain gate criteria, not proven installed behavior.

### Controlled Windows fixture gate (not executed; ordering superseded for one bootstrap)

After independent source acceptance and separate owner authorization, use
the exact reviewed source on a disposable non-production Windows fixture.
Run the existing Executor source CI selection (including all three native
Windows ledger/child/job-lifetime tests without skips), and the PS5.1
Test-ReleaseLauncher.ps1 and Test-MachineSecretPaths.ps1 tests. Verify
explicit visible launcher choice, cancel/redirect denial, native file
identity/no-delete, child-held exclusion after parent death, existing-only
startup and original status, corrupt/replaced ledger denial and manual
admission. Real mTLS positive/negative fixture inputs and actual interactive
stock prompt behavior still require proof. No install, real grant, live
ledger migration, real release or production credential access is implied.
See the Gateway owning contract for end-to-end CHECK and release boundaries.

**Owner decision (Stage 1.3, 2026-12-05):** for this one necessary real
bootstrap, the full disposable fixture-first ordering is superseded, not
passed. Use the existing primary Windows account; no G1/G2/VM. Accepted
three original native Python tests, DACL-only corrected ACL fixture and
unchanged launcher remain accepted in that bounded volume. Original ACL
STOP remains recorded; no full unmodified suite PASS. All remaining
evidence and runtime guards remain mandatory. Actual reviewed exact E/A
commits, CI/Impact, fresh owning NORMAL/authority/holds, positive drain
and exclusion (including external holders), original legacy DB identity,
history and pin, capacity, tools, port, material/ACL and executable
phase-aware recovery precede host cutover. Provision the fixed root only
as a real owner-authorized cutover, never by a synthetic initializer
against a working DB. Preserve the same existing receipt DB and ordinary
credentials; separately provision distinct protected materials and
existing-only release ledger/continuity. Setup GO, actual binding
readback, and exact run GO are separate. Before stock startup ensure no
unintended consumer work is eligible; prove actual startup, bounded
mTLS positive/negative, scoped status and restart with original ledger
receipts before dependent effects. Unsafe destructive negatives belong
only to isolated synthetic data; if proof is not safely obtainable, keep
the dependent criterion/effect OPEN/STOP. No silent fallback, old DB
restore, hold bypass or automatic re-pin. Full installed ordinary lifecycle,
Return/NORMAL and original Registry results remain distinct acceptance
after the necessary stock manual paired bootstrap. No general waiver.



Alternative disposable fixture input contract (optional evidence route, not a prerequisite or environment for the approved main-account bootstrap; prepare only, no run or owner action requested here):
reviewed A/E source manifests, isolated Windows account and disposable
storage, synthetic owner/actor/registration/phase records and paired roots,
fixture-only TLS server certificate/CA/client certificate and independent
bearer/proof key with negative variants; existing fixture ledgers and pinned
native identity; PS5.1 launcher and stock controller; visible console with
bounded local decisions (approved as a local fixture direction; actual gate requires separate GO). Record original IDs,
before/after identity and state digests, exact refusal/lost ACK and recovery,
no duplicate effect, NORMAL/Registry receipt binding and no grant/production
access. Include process death while inherited child lock remains held,
PREPARING/pending publication interruption, seal-to-delivery interruption,
phase cancel/unused/lost refusal ACK versus UNKNOWN, and deny unrelated manual/new CHECK while
unresolved. Prove ordinary Returned retains the exact original pair holds and is never Installed; expanding cancellation is separate. Exercise ordinary owner/machine ingress, active descendant after parent receipt, missing observation, external Docker holder/exec conflict, same physical ledger and exact continuity across restart, live union holds, automatic NORMAL re-entry; external unobserved daemon effects remain an explicit limitation. Missing fixture
inputs or unsupported console = STOP; no bypass or real deployment.

### Local continuation: original preparation retirement and shell drain

Under the existing host lease, a pinned existing release ledger with no
row in either action table can supply a bounded signed never-dispatched
proof for an exact currently published job. Stock and Gateway independently
check scoped invalidation and exact original Windows-first retirement;
retired action history is immutable and cannot be accepted for launch.
HELD/RELEASED/DISPATCHED and UNKNOWN are not retired by this proof.

The original Job drain witness is written by a bounded per-original helper
holding an inherited real Job handle, even after the parent exits. It
records zero active processes with signed original identity. Missing Job,
PID, receipt or witness is not evidence of drain. Original ledger terminal
receipt and continuity remain independently required; stock relevant
Docker/daemon/holder checks remain mandatory. No global process scan,
force-kill or general daemon quiescence claim. Actual native helper lifetime,
restart, ACL and performance remain required actual evidence; the single-bootstrap ordering decision above does not waive them.


### Stage 1.3: protected V2 lifecycle (source candidate)

The immutable prepared intent is not an expiring effect permit. V2 retains
the original acceptance proof and a separate bounded proof of the exact
durable DISPATCHED mapping, signed under the existing protected host binding
and checked by live Gateway authority before owning effects. A positive
HELD can be explicitly continued with a fresh transport proof of the same
valid owner decision; no extra ASK, no automatic HELD launch. V1 remains
strict. Expired effect and UNKNOWN use original readback/recovery, never
a second effect. An incomplete effect-proof write is UNKNOWN.

The controller history and resource candidate scans use the same terminal
CANCELLED validation; a superseded resource record with a proven finite
terminal prefix is historical, while unresolved old-controller records
still pin startup. Explicit original recovery fences invalidated HELD/RELEASED
before dispatch. Linked local evidence covers same-checkpoint replacement after
PROTECTED_UNUSED and archival of stale unpublished PREPARING/PREPARED, with
original ledger, records and resources retained. A changed checkpoint after
acceptance remains STOP/original recovery. No installed/native proof is implied.


### Linked ordinary continuation evidence (local fixture)

The existing stock Read-TypedDelivery path now has a linked fixture with
actual paired Registry operations, original receipts, retained phase records
and the Executor ledger. A lost phase ACK leaves the original phase pending;
passive readback settles it, and explicit original continuation advances the
next phase. A changed backup record cannot settle Promote; restoring the
original allows NORMAL readback without another host action. The fixture
covers retained V1 and V2 intents. V2 joins virtual WebAuthn decisions, exact
frozen phase authority and owning stock NORMAL/readback; native host effects
remain fixture seams, not installed or Windows Apply/Backup/Promote proof.

The stock WAIT_SOURCE fixture exercises seven non-exact observations before
one exact source observation and one finite resource prefix. Executor polling
consumes the stock fixture results without a CHECK ledger action. Mirror
Preview/confirm/Pull and original result remain owner-local; Fortis observes
the exact source independently, not the causation or browser-session receipt.
The existing Gateway Mirror read scope does not adopt browser receipts.
A mandatory machine-verifiable browser receipt would require a separately
reviewed narrow binding; no machine Pull or new receipt service is added.
Same-checkpoint replacement, invalidated HELD/RELEASED recovery and stale
unpublished archival have linked local evidence. Following a lawful NO_DEPLOYMENT
source advance, the unpublished archive can be followed by fresh stock resource
steps, publication and both loaders (modeled native effects and material preparation).
A revoked/expired original intent can be read against an exact replayed Registry
prefix after drift; this is not a new terminal disposition. A retained historical
PROTECTED_UNUSED proof stays valid as historical evidence, but strict same-checkpoint
replacement still refuses drift. The distinct accepted-action retirement route
requires the original PROTECTED_UNUSED ledger/archive, exact scoped original
readback and authenticated retirement marker. Only a source-only checkpoint
advance accounted for by original completed Core composite registration receipts,
with unchanged release-event count, can use this route. It retains original records
and resources and settles Windows-first publication. The revoked live begin stays
in place until the next exact authorized projection; the old begin/context and
their terminal marker are retained under original attempt identity. Startup
verifies the archived predecessor and the still-revoked begin. Both inventories
require exact latest selection or a positive retirement marker, and the ledger
retains a single predecessor chain even across different release IDs. Original
by-action history remains readable; the retired selection is not active by release. A linked local fixture exercises NO_DEPLOYMENT
drift, subsequent changed Desired/releaseId, two terminal retirements, fresh phase
and CHECK decisions and stock CHECK_SEALED/freeze/clone verification. No current
pointer or new action is authorized by STOP/NOT_FOUND or UNKNOWN alone. This is
local evidence with modeled native resource observations, not independent source
acceptance, native Windows or installed delivery proof.
RELEASED readiness WAIT or unavailable secondary readback preserves the confirmed
original state; only positively identified invalidation offers original recovery.

For the mixed same-checkpoint replacement recovered before its own context is
written, the retained context can still belong to the previous attempt. The
current original archive must prove unused with null context; the actual ledger
replacement link and authenticated previous terminal archive bind that retained
context to its previous job, attempt and exact same-checkpoint preparation.
Retirement verifies both immutable entries and archives the exact old context
bytes under its own attempt identity, separately from the current revoked begin
and current terminal marker. A missing, foreign or mismatched predecessor
fails closed; neither a missing context nor a STOP alone is authority. The
revoked current begin stays live until fresh exact authorized CHECK. A lost
revoke ACK is recoverable only with positive exact original revoked/unused
readback, not a second live projection. The mixed linked local fixture and
mandatory A-only predecessor proof case are not native/installed acceptance.

The accepted retirement contract remains source-only: original completed
Merge & Register source receipts and unchanged release-event count. Ordinary
owner reports (including historical/external results) can advance the release
journal without source advancement; ordinary begin is excluded for mandatory
protected paired subjects. The reviewed enrollment scope includes owner reports,
but current configured/effective policy and admission are not yet established
(E2). This is a concrete conditional non-source route, not a grant or proof of
an actual event. A report-induced drift remains fail-closed for this retirement
path. Do not prohibit independent lawful reporting or broaden recovery from
generic journal suffixes: any needed report-receipt accounting requires a
separate scoped decision and exact evidence.

The same authenticated retained-context settlement also precedes a fresh
same-checkpoint replacement when the current unused action has a null
context and its direct predecessor owns the retained context. Under the
existing host/controller exclusions, the exact original terminal proof and
revoked begin are verified, the old context copies are preserved under the
original attempt identity, and only then may replacement material be
published. The current action remains selected until the normal replacement
publication; this exact-checkpoint marker cannot authorize retirement
publication. A lost settlement ACK resumes the same original disposition.
The exact checkpoint, hold snapshot, original archives and fresh CHECK
authority are still required. No NO_DEPLOYMENT event is required.

Scope decision: do not expand accepted retirement to non-source journal
drift now. The enrolled report/group-report and optional begin routes remain
in E3/E3M and Functional V1. Current effective E2 permission remains UNKNOWN:
the passive workspace capabilities read was denied. Obtain scoped configured
and effective owner-policy/admission readback without an ASK, discovery or
effect; if a lawful route is confirmed and required, separately review exact
original-receipt accounting. This does not block unrelated lawful work or
condition isolated native source-only tests on unrelated report admission.
