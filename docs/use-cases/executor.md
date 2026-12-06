# Windows Executor — эксплуатационные сценарии

**Границы:** Windows PowerShell 5.1 под обычным пользователем, один loopback listener на порту 10443. Gateway подключается через host.docker.internal:10443 с mTLS. ASK не песочница и не автоматический анализ PowerShell; owner-only API не является машинным proxy.

<a id="uc-pse-001"></a>

## UC-PSE-001 — Проверка работающего Windows Executor

**Когда:** перед первым использованием, после запуска, смены source и для диагностики доступности.

**Как:**

1. Владелец проверяет чистый синхронизированный Windows fortis-powershell-executor/main, одобренный SHA, Script Center adapter, non-admin identity, защищённые TLS/secret-файлы и ровно один процесс. Проверяет, что процесс использует **прежнюю текущую SQLite**, а не новый пустой файл.
2. Баннер Owner-only: **OWNER_SHELL_MTLS_READY (no browser or machine API; do not run elevated)**. Баннер Machine ASK: **OWNER_SHELL_MTLS_READY (machine ASK proof verifier enabled; non-admin)**. Баннер не доказывает прохождение WebAuthn или один реальный effect.
3. Проверить сертификат SAN/CA и mTLS из фактического Gateway. TCP reachable не подтверждает TLS/идентичность. На текущем Windows-хосте netstat/Get-NetTCPConnection давали нулевые listen-count при работающем TCP: нельзя доверять им как единственному признаку остановки.
4. Читать SQLite агрегаты shell_receipts и shell_machine_bindings только через mode=ro и PRAGMA query_only=ON; сохранить старые owner-only receipts. Никаких SQL UPDATE/DELETE, смены DB или печати секретов.
5. Для controlled switch владелец независимо подтверждает отсутствие активной команды и detached children, мягко останавливает один экземпляр, проверяет Windows loopback TCP, только затем запускает один зарегистрированный Script Center entry. Не force-kill и не второй listener.

**Готово:** один non-admin процесс на проверенном source/config с прежней DB; Gateway mTLS verified. Host process/SQLite проверки и owner quiescence не подменяются TCP.

См. [API](../API.md), [Machine ASK](../MACHINE-ASK-V1.md), [Script Center launch](https://github.com/AlexPastukhh/script-control-center/blob/main/docs/OWNER-POWERSHELL-EXECUTOR-LAUNCH.md).

<a id="uc-pse-002"></a>

## UC-PSE-002 — Однократная команда через ASK-only V1

**Когда:** допущенный Repo actor хочет выполнить PowerShell на зарегистрированной Windows-цели.

**Как:**

1. Только штатный Repo PowerShellMachineClient; capabilities: configured=true, policy=ASK, machineExecutionAutoApprove=false, version=1. Клиент не выбирает URL, bearer, proof, identity или DB. Нельзя пользоваться Owner Portal PowerShell tab как машинным proxy.
2. Новый UUID + точный target windows-owner + полная команда создают Core PENDING. До решения owner нет dispatch. При транспортной неопределённости **только** readback исходного UUID; не submit повторно и не создавать новый UUID.
3. Владелец читает полную команду/actor/target/hash во вкладке **«На согласовании»**, подтверждает отдельным WebAuthn либо отклоняет. ИИ не принимает своё решение.
4. При Approve Gateway выдаёт короткоживущий proof, Windows проверяет mTLS, отдельный bearer, MAC, срок, actor/target/UUID/command digest и резервирует durable receipt до запуска. Ожидаемый Core audit: PENDING → APPROVED → DISPATCHED → EXECUTED; сверить bound result через typed readback и Windows SQLite read-only.
5. При Reject ожидается только PENDING → REJECTED без dispatch/Windows receipt. Проверять отдельно Core audit и Windows SQL-агрегаты.

**Готово:** exact-command EXECUTED с exit code/receipt или REJECTED без исполнения. Одна квитанция сама по себе не независимый подсчёт запусков PowerShell-процесса.

**Датированное evidence (2026-11-18):** одно Get-Date завершилось EXECUTED/exitCode=0, SHA/UUID совпали, Windows SQLite содержала одну machine-bound и одну прежнюю owner-only квитанцию. Reject доказан Core/audit без dispatch; Windows no-receipt readback ещё ожидается. В stderr успешной команды оставался CLIXML progress/символ замены, необходим отдельный разбор.

<a id="uc-pse-003"></a>

## UC-PSE-003 — UNCERTAIN, replay, restart и recovery

**Когда:** потерян ACK, timeout, crash, DISPATCHED/UNCERTAIN, чужой proof или требуется rollback.

**Как:**

1. **STOP** новым Windows-effects при неопределённом исходе. Читать исходный UUID/командный digest, Core audit, scoped machine GET, SQLite read-only и Windows process evidence. Не подменять статус, не retry эффекта и не делать новый UUID в обход блокировки.
2. Изменённая команда с прежним UUID — конфликт. Неверный/истёкший proof, Bearer, mTLS, Host, actor/target, Idempotency-Key — отказ до runner. Owner-only route не замена Machine ASK.
3. Состояния DISPATCHED/UNCERTAIN Windows SQLite блокируют дальнейший эффект. Отсутствие ACK, тайм-аут и nonzero exit **не доказывают отсутствия эффекта**; проверить возможные detached children.
4. Rollback сохраняет текущие TLS/config/ACL/SQLite, original receipts и единственный listener. Не восстанавливать старый DB snapshot; не путать Gateway Core UNCERTAIN/CLAIMED с Windows SQLite.
5. Fault injection lost ACK, timeout, forged proof, restart и replay проводить в изолированном тесте или отдельно разрешённом owner maintenance window. Не разрушать production только ради отметки PASS.

**Готово:** эффект подтверждён проверенным receipt либо остаётся UNKNOWN/UNCERTAIN без повтора. Отделять source/offline PASS от live PASS.

**Покрытие (2026-11-18):** 23/23 Executor и 35/35 Gateway offline tests, включая expiry, proof binding, replay, timeout blocking, restart retention. Live Gateway DENY для чужого target, approved flag, unknown field, empty command; no-client-cert TLS отвергнут. Live timeout/restart/forged-proof испытания не заявлены.


### Stage 1.3 protected ordinary release (local candidate)

Existing protected session uses the original ledgers and host lifetime
exclusion. Startup reconciles exact original material/phase evidence,
never dispatches a replacement CHECK or phase from UNKNOWN. Exceptional
original resume selects only a unique unfinished durable action.
Ordinary shell mode preserves both ingress paths in NORMAL under live holds
and the shared lease, with controlled original receipt continuity and
process/job observation. Maintenance waits for relevant children and stock
resource readback; unknown effects remain STOP. Automatic NORMAL re-entry
requires unchanged identity/history and released holds; no legacy fallback.
See [API](../API.md#controlled-windows-fixture-gate-not-executed). Native
Windows, actual grants and installation are not accepted by local fixtures.

The local continuation adds a signed positive original Job drain witness
using the inherited Job handle; process disappearance by itself remains
UNKNOWN. Preserve exact ledger identity/terminal receipt and existing stock
resource checks. No generic cancellation or host effect from absence of a
row; only exact never-dispatched retirement under both exclusions and fresh
scoped invalidation can remove a published preparation's current pointer.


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
