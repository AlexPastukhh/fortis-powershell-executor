"""Actual opt-in Windows composition for the stock ordinary CHECK.

No provisioning, arbitrary command/argv, or background restart of a
controller after DISPATCHED. Profile and existing ledgers are owner-private.
A missing or incompatible profile is a startup error, never a fallback to
the unguarded legacy writer. The old shell remains status-only in this
explicit mode; generic execution has no proven detached/Docker lifetime.
"""
from contextlib import contextmanager
import hashlib
import hmac
import json
import os
from pathlib import Path
import subprocess
import threading
import time
import uuid
import sqlite3
from .release_handoff import (ReleaseHandoffStore, ReleaseDenied, exact_job, need,
                              digest, matches, UUID, HEX, SHA, NAME, canonical, DOMAIN)
from .release_effect_boundary import HostEffectBoundary
from .release_check_worker import ReleaseCheckWorker,context_checked
from .release_handoff_http import ReleaseHTTPBinding
from .windows_release_lifetime import console_available,launch
from .existing_ledger import ExistingLedger,ContinuingLegacyLedger,legacy_history,legacy_quiescent

MAX=1048576
ERROR='RELEASE_PROTECTED_HOST_REQUIRED'
SETTINGS={'config','configSha256','probes','probesSha256','vaultVolume',
          'enableDynamicGitHubRepositories','enableOwnerShell','enableActionCoreNetwork',
          'enableObservatoryNetwork','ciControlRepositories','preserveUncertainRequests','preserveClaimedJobs'}

def exact(value,fields):
    need(type(value) is dict and set(value)==set(fields),ERROR)

def strict(raw):
    def pairs(items):
        result={}
        for k,v in items:
            need(k not in result,ERROR);result[k]=v
        return result
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=lambda _:(_ for _ in ()).throw(ReleaseDenied(ERROR)))

def host_root():
    return Path(os.environ['LOCALAPPDATA'])/'Fortis'/'OwnerShell'/'release-handoff'

def powershell():
    # Fixed system Windows PowerShell, not a PATH-selected interpreter.
    return str(Path(os.environ['SystemRoot'])/'System32'/'WindowsPowerShell'/'v1.0'/'powershell.exe')

def private(path):
    path=Path(path)
    need(path.is_absolute() and not path.is_symlink() and path.exists(),ERROR)
    check=Path(__file__).resolve().parents[1]/'Assert-ReleasePrivateHost.ps1'
    p=subprocess.run([powershell(),'-NoLogo','-NoProfile','-NonInteractive','-File',str(check),
                      '-Path',str(path)],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                      stderr=subprocess.DEVNULL,timeout=15,check=False)
    need(p.returncode==0 and p.stdout.strip()==b'FORTIS_RELEASE_PRIVATE_HOST_PASS',ERROR)
    return True

def read(path,*,verify=True,limit=MAX):
    path=Path(path)
    if verify:private(path)
    before=path.stat()
    need(path.is_file() and before.st_nlink==1 and 0<before.st_size<=limit,ERROR)
    with path.open('rb') as f:raw=f.read(limit+1)
    after=path.stat()
    need(len(raw)==before.st_size and (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns)==
         (after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns),ERROR)
    return raw

PREPARATION_RETIRE_DOMAIN=b'fortis:ordinary-preparation-never-dispatched:v1\n'
REPLACEMENT_DOMAIN=b'fortis:ordinary-protected-unused-publication:v1\n'
ACCEPTED_RETIRE_DOMAIN=b'fortis:ordinary-accepted-drift-retirement:v1\n'
PREPARATION_RETIRE_REASONS=('SOURCE_CHECKPOINT_CHANGED','CORE_HISTORY_CHANGED',
                           'PHASE_APPROVAL_EXPIRED','PHASE_APPROVAL_UNAVAILABLE')

def retirement_checked(marker,job,key,ledger_pin):
    exact(marker,('proof','reason','witnessDigest'))
    need(marker['reason'] in PREPARATION_RETIRE_REASONS and matches(HEX,marker['witnessDigest']),ERROR)
    proof=marker['proof'];exact(proof,('claims','mac'));c=proof['claims']
    exact(c,('schemaVersion','releaseId','actionId','jobDigest','ledgerPinDigest','issuedAt','expiresAt'))
    need(type(c['schemaVersion']) is int and c['schemaVersion']==1
         and c['releaseId']==job['releaseId'] and c['actionId']==job['actionId']
         and c['jobDigest']==digest(job) and c['ledgerPinDigest']==digest(ledger_pin)
         and type(c['issuedAt']) is int and type(c['expiresAt']) is int
         and 0<c['expiresAt']-c['issuedAt']<=60 and matches(HEX,proof['mac'])
         and hmac.compare_digest(proof['mac'],hmac.new(key,PREPARATION_RETIRE_DOMAIN+canonical(c),hashlib.sha256).hexdigest()),ERROR)
    return marker


def accepted_retirement_checked(entry,marker,key,ledger_pin):
    from .release_check_worker import unused_absence_checked
    exact(marker,('proof','readback','witnessDigest','mac')+(('contextPredecessor',) if 'contextPredecessor' in marker else ()))
    body={k:v for k,v in marker.items() if k!='mac'}
    need(matches(HEX,marker['witnessDigest']) and matches(HEX,marker['mac'])
         and hmac.compare_digest(marker['mac'],hmac.new(key,ACCEPTED_RETIRE_DOMAIN+canonical(body),hashlib.sha256).hexdigest()),ERROR)
    proof=marker['proof'];exact(proof,('claims','status','mac','archive'))
    c=proof['claims'];status=proof['status'];archive=proof['archive'];job=entry['job'];ctx=entry['contextBinding']
    exact(c,('schemaVersion','jobDigest','ledgerPinDigest','statusDigest'))
    exact(status,('releaseId','actionId','jobDigest','state','approvalId','stopReason','contextBinding','controllerOutcome'))
    exact(archive,('context','absence'))
    outcome=status['controllerOutcome'];exact(outcome,('state','attemptId','intentDigest','pairDigest','receiptDigest','archiveDigest'))
    need(c['schemaVersion']==1 and c['jobDigest']==status['jobDigest']==digest(job)
         and c['ledgerPinDigest']==digest(ledger_pin) and c['statusDigest']==digest(status)
         and matches(HEX,proof['mac'])
         and hmac.compare_digest(proof['mac'],hmac.new(key,REPLACEMENT_DOMAIN+canonical(c),hashlib.sha256).hexdigest())
         and status['actionId']==job['actionId'] and status['releaseId']==job['releaseId']
         and status['state']=='STOP_BEFORE_EFFECT' and status['stopReason']=='PROTECTED_UNUSED'
         and status['contextBinding']==ctx and outcome['state']=='STOP_BEFORE_EFFECT'
         and all(outcome[k]==ctx[k] for k in ('attemptId','intentDigest','pairDigest'))
         and outcome['archiveDigest']==digest(archive) and outcome['receiptDigest']==digest(archive['absence']),ERROR)
    old=entry['manifest']['checkpoint'];normal=entry['intent']['normal']
    for value in (archive['absence'],marker['readback']):
        unused_absence_checked(value,ctx)
        cp=value['checkpoint'];h=value['holdSnapshot']
        need(cp['profileDigest']==old['profileDigest'] and h['instanceId']==normal['registryInstanceId']
             and h['scopeDigest']==normal['scopeDigest'] and h['holds']==[]
             and h['snapshotRevision']==cp['snapshotRevision'] and h['eventDigest']==cp['eventDigest'],ERROR)
        if value['exactPredecessor']:
            need(cp==old and h==entry['intent']['compatibility']['registry']['holdSnapshot'],ERROR)
        else:
            need(cp['snapshotRevision']>old['snapshotRevision'] and cp['sourceRevision']>=old['sourceRevision']
                 and cp['snapshotRevision']-cp['sourceRevision']>=old['snapshotRevision']-old['sourceRevision']
                 and cp['eventDigest']!=old['eventDigest'],ERROR)
    a=archive['absence']['checkpoint'];b=marker['readback']['checkpoint']
    need(marker['readback']['exactPredecessor'] is False
         and b['sourceRevision']>old['sourceRevision']
         and b['snapshotRevision']-b['sourceRevision']==old['snapshotRevision']-old['sourceRevision']
         and b['snapshotRevision']>=a['snapshotRevision'] and b['sourceRevision']>=a['sourceRevision']
         and (b['snapshotRevision']!=a['snapshotRevision'] or a==b),ERROR)
    return marker


def drift_predecessor_checked(entry,actions):
    earlier=[e for e in actions.values() if 'acceptedRetirement' in e
             and e['manifest']['normalDigest']==entry['manifest']['normalDigest']
             and e['manifest']['sourceRecordDigest']==entry['manifest']['sourceRecordDigest']]
    if not earlier:
        need('driftPredecessor' not in entry,ERROR);return None
    if 'replacement' in entry:
        need('driftPredecessor' not in entry,ERROR);return None
    old=earlier[-1];marker=old['acceptedRetirement'];link=entry.get('driftPredecessor')
    expected={'priorActionId':old['job']['actionId'],'priorAttemptId':old['contextBinding']['attemptId'],
              'retirementDigest':digest(marker)}
    cp=entry['manifest']['checkpoint'];before=marker['readback']['checkpoint']
    roots=lambda e:{(x['device'],x['inode']) for x in e['intent']['compatibility']['roots'].values()}
    need(link==expected and entry['contextBinding']['attemptId']!=old['contextBinding']['attemptId']
         and entry['contextBinding']['targetNonce']!=old['contextBinding']['targetNonce']
         and entry['intent']['normal']==old['intent']['normal']
         and entry['contextBinding']['sourceRunId']==old['contextBinding']['sourceRunId']
         and cp['profileDigest']==before['profileDigest'] and cp['snapshotRevision']>=before['snapshotRevision']
         and cp['sourceRevision']>=before['sourceRevision']
         and (cp['snapshotRevision']!=before['snapshotRevision'] or cp==before)
         and not roots(entry)&roots(old),ERROR)
    return expected


class ProtectedHost:
    def __init__(self,root,shell_db,*,manual=False,verify_controller=True):
        self.root=Path(root);self.shell_db=Path(shell_db)
        self.verify_controller=verify_controller
        from .owner_shell import require_owner_windows
        require_owner_windows()
        need(self.root==host_root(),ERROR)
        private(self.root)
        self.profile=strict(read(self.root/'profile.json'))
        p=self.profile
        exact(p,('schemaVersion','controller','controllerSha256','owner','actor','settings',
                 'shellReceiptDb','legacyWritersQuiescent','legacyQuiescenceEvidenceDigest','executorRoot','ledgerPins')+
              tuple(k for k in ('phaseMode','shellMode','preparationMode') if k in p))
        need(p.get('phaseMode','fixture-console') in ('portal','fixture-console'),ERROR)
        need(p.get('preparationMode','retained-only') in ('automatic','retained-only'),ERROR)
        need(type(p['schemaVersion']) is int and p['schemaVersion']==2 and matches(HEX,p['controllerSha256'])
             and type(p['owner']) is str and 0<len(p['owner'])<=128 and matches(NAME,p['actor'])
             and p['legacyWritersQuiescent'] is True and matches(HEX,p['legacyQuiescenceEvidenceDigest'])
             and self.shell_db.resolve(strict=True)==Path(p['shellReceiptDb']).resolve(strict=True)
             and Path(p['executorRoot']).resolve(strict=True)==Path(__file__).resolve().parents[1],ERROR)
        exact(p['settings'],SETTINGS)
        for k in ('enableDynamicGitHubRepositories','enableOwnerShell','enableActionCoreNetwork','enableObservatoryNetwork'):
            need(type(p['settings'][k]) is bool,ERROR)
        for k in ('config','probes'):
            need(matches(HEX,p['settings'][k+'Sha256']),ERROR)
        self.controller=Path(p['controller'])
        need(self.controller.is_absolute() and self.controller.name=='Manage-Integrations.ps1'
             and self.controller.parent.name=='deploy' and self.controller.parent.parent.name=='fortis_approvals',ERROR)
        self.key=read(self.root/'proof-key',limit=4096)
        self.bearer=read(self.root/'bearer',limit=256).decode('ascii').strip()
        need(32<=len(self.key)<=4096 and 32<=len(self.bearer)<=256
             and self.key!=self.bearer.encode('ascii'),ERROR)
        normal_shell=p.get('shellMode','fixture-status-only')=='ordinary'
        need(p.get('shellMode','fixture-status-only') in ('ordinary','fixture-status-only'),ERROR)
        self.boundary=HostEffectBoundary(self.root/'host.lock',trusted=self.trusted,normal=self.normal,
                                         shell_disabled=not normal_shell,
                                         shell_admission=self.shell_admission if normal_shell else None)
        for path in (self.shell_db,self.root/'release.sqlite'):private(path)
        exact(p['ledgerPins'],('legacy','release'))
        self.shell_observation=None
        if normal_shell:
            from .shell_effect_observation import ShellEffectObservation
            self.legacy_ledger=ContinuingLegacyLedger(self.shell_db,p['ledgerPins']['legacy'],
                self.root/'shell-continuity.jsonl',key=self.key,trusted=private)
            self.shell_observation=ShellEffectObservation(self.root,key=self.key,trusted=private,ledger=self.legacy_ledger)
            # Do not settle a pending DB transition without the host lease.
            # Actual unresolved shell effects are visible, not startup loss.
            if manual:
                with self.legacy_ledger.connect():pass
        else:
            self.legacy_ledger=ExistingLedger(self.shell_db,p['ledgerPins']['legacy'],
                                              readonly=True,validate=legacy_history)
            with self.legacy_ledger.connect() as db:
                need(legacy_quiescent(db), 'RELEASE_LEGACY_UNRESOLVED')
        self.release_pin=p['ledgerPins']['release']
        if not manual:private(self.root/'host.lock')
        self.store=None
        self._preparation_diagnostics={}
        self._source_wait=None # latest advisory stock observation, never admission
        self.inventory()

    def shell_admission(self,lifetime):
        # Both ingress modes use the same live union of holds; a stale NORMAL
        # publication alone is not permission. Stock reads under host lease.
        env={k:v for k,v in os.environ.items() if not any(x in k.upper() for x in
              ('TOKEN','SECRET','PASSWORD','FORTIS_','GITHUB_','GH_','AUTH','KEY'))}
        try:
            result=self._launch_result([powershell(),'-NoLogo','-NoProfile','-File',str(self.controller),
                '-Action','ProbeOrdinaryShellAdmission'],lifetime,env,False)
            return result=={'shellAllowed':True}
        except Exception:return False

    def trusted(self,path):
        return Path(path)==self.root/'host.lock' and private(self.root) and private(path)

    def inventory(self):
        need(strict(read(self.root/'profile.json'))==self.profile
             and read(self.root/'proof-key',limit=4096)==self.key
             and read(self.root/'bearer',limit=256).decode('ascii').strip()==self.bearer,ERROR)
        if self.verify_controller:
            need(hashlib.sha256(read(self.controller,limit=4*MAX)).hexdigest()==self.profile['controllerSha256'],ERROR)
        for k in ('config','probes'):
            need(hashlib.sha256(read(Path(self.profile['settings'][k]))).hexdigest()==
                 self.profile['settings'][k+'Sha256'],ERROR)
        raw=strict(read(self.root/'materials.json'));exact(raw,('schemaVersion','actions','current'))
        need(type(raw['schemaVersion']) is int and raw['schemaVersion']==1 and type(raw['actions']) is list
             and len(raw['actions'])<=32 and type(raw['current']) is dict,ERROR)
        actions={}
        for entry in raw['actions']:
            extra=('replacement','replacementAttemptId') if 'replacement' in entry else ()
            if 'retired' in entry:
                need(not extra,ERROR);extra=('retired',)
            if 'acceptedRetirement' in entry:extra+=('acceptedRetirement',)
            if 'driftPredecessor' in entry:extra+=('driftPredecessor',)
            exact(entry,('job','manifest','intent','contextBinding',*extra))
            need(not ('retired' in entry and 'acceptedRetirement' in entry),ERROR)
            job=exact_job(entry['job']);m=entry['manifest'];i=entry['intent']
            exact(m,('schemaVersion','sourceRunId','sourceRecordDigest','sourceSha','controllerSha256','normalDigest',
                     'targetNonce','artifacts','checkpoint','items','gatewayProfileDigest','registryProfileDigest','launchPinsDigest'))
            ctx=context_checked(entry['contextBinding'],job);auth=i['authorization'];c=i['compatibility']
            need(job['actionId'] not in actions
                 and digest(m)==job['manifestDigest'] and m['sourceSha']==job['sourceSha']
                 and m['controllerSha256']==job['controllerSha256'] and ctx['intentDigest']==digest(i)
                 and ctx['attemptId']==auth['attemptId'] and ctx['targetNonce']==auth['targetNonce']==m['targetNonce']
                 and ctx['sourceRecordDigest']==auth['sourceRecordDigest']==m['sourceRecordDigest']
                 and ctx['sourceRunId']==m['sourceRunId'] and digest(i['normal'])==m['normalDigest']==auth['normalDigest']
                 and digest(c)==auth['compatibilityDigest'] and c['artifacts']==m['artifacts']
                 and c['registry']['items']==m['items'] and c['registry']['checkpoint']==m['checkpoint']
                 and c['gateway']['profileDigest']==m['gatewayProfileDigest']
                 and c['registry']['profileDigest']==m['registryProfileDigest']
                 and digest({'kind':'ORDINARY_CHECK_LAUNCH_V1','sourceRunId':ctx['sourceRunId'],
                             'controllerSha256':job['controllerSha256'],'intentDigest':ctx['intentDigest'],
                             'pairDigest':ctx['pairDigest']})==m['launchPinsDigest'],ERROR)
            if 'retired' in entry:retirement_checked(entry['retired'],job,self.key,self.release_pin)
            if 'acceptedRetirement' in entry:accepted_retirement_checked(entry,entry['acceptedRetirement'],self.key,self.release_pin)
            marker=entry.get('acceptedRetirement',{})
            if 'contextPredecessor' in marker:
                retained=marker['contextPredecessor']
                link=retained['link']
                prior=actions.get(link['priorActionId'])
                context=retained['proof']['archive']['context']
                need(prior is not None and context is not None
                     and prior['job']==context['checkAuthorization']['job']
                     and prior['manifest']==context['checkAuthorization']['manifest']
                     and prior['intent']==context['intent']
                     and entry.get('replacementAttemptId')==link['priorAttemptId']==prior['contextBinding']['attemptId'],ERROR)
            drift_predecessor_checked(entry,actions)
            actions[job['actionId']]=entry
        for release,ident in raw['current'].items():
            need(matches(UUID,release) and ident in actions and actions[ident]['job']['releaseId']==release
                 and 'retired' not in actions[ident] and 'acceptedRetirement' not in actions[ident],ERROR)
        grouped={}
        for entry in actions.values():
            release=entry['job']['releaseId'];prior=grouped.get(release)
            if prior is not None and not ({'retired','acceptedRetirement'}&prior.keys()):
                old=prior['manifest'];fresh=entry['manifest']
                need(entry.get('replacementAttemptId')==prior['contextBinding']['attemptId']
                     and entry['replacement']['exactPredecessor'] is True
                     and {k:v for k,v in old.items() if k!='launchPinsDigest'}==
                         {k:v for k,v in fresh.items() if k!='launchPinsDigest'},ERROR)
            grouped[release]=entry
        need(raw['current']=={r:e['job']['actionId'] for r,e in grouped.items()
             if not ({'retired','acceptedRetirement'}&e.keys())},ERROR)
        if self.store is not None:
            self._verify_controller_history(actions)
        return actions,raw['current']

    def _verify_controller_history(self,actions):
        # A controller upgrade is not a new identity for an old launch.
        # Old material is readable only with its original terminal ledger
        # evidence; an unresolved or never dispatched old entry still pins
        # the old executable. No row may disappear to make cutover pass.
        current=self.profile['controllerSha256']
        base=self.root.parents[1]/'GatewayReleases'
        for path in base.glob('ordinary-resources-*.json'):
            row=self._resource_record(path)
            need(row['phase'] in ('PUBLISHED','CANCELLED') or row['controllerSha256']==current,
                 'RELEASE_CONTROLLER_ORIGINAL_PIN_REQUIRED')
        for path in base.glob('ordinary-preparation-*.json'):
            row=strict(read(path))
            need(row['phase']=='PUBLISHED' or row.get('pins',{}).get('controllerSha256')==current,
                 'RELEASE_CONTROLLER_ORIGINAL_PIN_REQUIRED')
        with self.store.db(readonly=True) as db:
            need(self.store.ledger_complete(db),'RELEASE_CONTROLLER_HISTORY_UNCONFIRMED')
            rows={}
            for table in ('release_actions','release_action_history'):
                for row in db.execute('SELECT * FROM '+table):
                    need(row['id'] not in rows,'RELEASE_CONTROLLER_HISTORY_UNCONFIRMED')
                    rows[row['id']]=row
                    job=exact_job(json.loads(row['job']))
                    if job['controllerSha256']!=current:
                        need(row['id'] in actions and actions[row['id']]['job']==job,
                             'RELEASE_CONTROLLER_HISTORY_UNCONFIRMED')
            for ident,entry in actions.items():
                job=entry['job']
                if 'replacement' in entry:
                    prior=[e for e in actions.values() if
                           e['contextBinding']['attemptId']==entry['replacementAttemptId']]
                    need(len(prior)==1 and prior[0]['job']['releaseId']==job['releaseId']
                         and prior[0]['job']['actionId']!=ident,ERROR)
                    old=prior[0];oldrow=rows.get(old['job']['actionId'])
                    need(oldrow is not None and oldrow['digest']==digest(old['job']),ERROR)
                    ctx,outcome=self.store.protected_stop(db,oldrow)
                    need(ctx==old['contextBinding'] and outcome['absence']==entry['replacement'],ERROR)
                    saved=strict(read(base/('maintenance-unused-'+ctx['attemptId']+'.json')))
                    need(digest(saved)==outcome['archiveDigest'] and saved['absence']==entry['replacement']
                         and entry['replacement']['exactPredecessor'] is True,ERROR)
                    if ident in rows:
                        link=self.store.replacement_for(db,rows[ident])
                        need(link is not None and 'retirementDigest' not in link
                             and link['priorActionId']==old['job']['actionId'],ERROR)
                row=rows.get(ident)
                if row is not None:
                    link=self.store.replacement_for(db,row)
                    if 'driftPredecessor' in entry:
                        need(link is not None and all(link.get(k)==v for k,v in entry['driftPredecessor'].items()),ERROR)
                    elif 'replacement' in entry:
                        need(link is not None and 'retirementDigest' not in link
                             and link['priorAttemptId']==entry['replacementAttemptId']
                             and link['priorReceiptDigest']==digest(entry['replacement']),ERROR)
                    else:need(link is None,ERROR)
                if 'driftPredecessor' in entry:
                    prior=actions[entry['driftPredecessor']['priorActionId']]
                    archived=base/('ordinary-retired-preparation-'+prior['job']['actionId']+'.json')
                    record=strict(read(archived))
                    need(record['phase']=='PUBLISHED' and record['prepared']['checkMaterial']['executor']==
                         {k:v for k,v in prior.items() if k!='acceptedRetirement'},ERROR)
                    resources=strict(read(base/('ordinary-retired-resources-'+prior['job']['actionId']+'.json')))
                    need(resources['phase']=='PUBLISHED' and resources['targetNonce']==prior['manifest']['targetNonce'],ERROR)
                if ident in rows and 'driftPredecessor' not in entry and 'replacement' not in entry:
                    need(self.store.replacement_for(db,rows[ident]) is None,ERROR)
                if 'acceptedRetirement' in entry:
                    marker=entry['acceptedRetirement'];row=rows.get(ident)
                    need(row is not None and row['digest']==digest(job) and row['owner']==self.profile['owner']
                         and row['actor']==self.profile['actor'],ERROR)
                    ctx,outcome=self.store.protected_stop(db,row)
                    status={**self.store.public(row),'stopReason':'PROTECTED_UNUSED','contextBinding':ctx,
                            'controllerOutcome':{k:v for k,v in outcome.items() if k!='absence'}}
                    saved=strict(read(base/('maintenance-unused-'+ctx['attemptId']+'.json')))
                    need(status==marker['proof']['status'] and saved==marker['proof']['archive']
                         and outcome['archiveDigest']==digest(saved),ERROR)
                    if 'contextPredecessor' in marker:
                        evidence=marker['contextPredecessor'];exact(evidence,('link','proof'))
                        link=self.store.replacement_for(db,row)
                        need(saved['context'] is None and 'replacement' in entry
                             and link==evidence['link'],ERROR)
                        prior=rows[link['priorActionId']]
                        expected=self._terminal_proof(db,actions[prior['id']],prior)
                        old=strict(read(base/('maintenance-unused-'+link['priorAttemptId']+'.json')))
                        need(evidence['proof']=={**expected,'archive':old}
                             and old['context'] is not None,ERROR)
                    continue
                if 'retired' in entry:
                    # An inventory marker must never hide an actual ledger
                    # action, including HELD, RELEASED, CLAIMED or history.
                    need(ident not in rows,'RELEASE_PREPARATION_RETIREMENT_CONFLICT')
                    if job['controllerSha256']!=current:
                        archive=base/('ordinary-retired-preparation-'+ident+'.json')
                        saved=strict(read(archive))
                        original={k:v for k,v in entry.items() if k!='retired'}
                        need(saved['phase']=='PUBLISHED' and saved['prepared']['checkMaterial']['executor']==original,
                             'RELEASE_CONTROLLER_ORIGINAL_PIN_REQUIRED')
                    continue
                if job['controllerSha256']==current:continue
                row=rows.get(ident)
                need(row is not None and row['digest']==digest(job)
                     and row['owner']==self.profile['owner'] and row['actor']==self.profile['actor'],
                     'RELEASE_CONTROLLER_ORIGINAL_PIN_REQUIRED')
                if row['state']=='STOP_BEFORE_EFFECT' and row['stop_reason']=='PROTECTED_UNUSED':
                    self.store.protected_stop(db,row)
                    continue
                need(row['state']=='CHECK_SEALED','RELEASE_CONTROLLER_ORIGINAL_PIN_REQUIRED')
                saved=db.execute('SELECT context,context_digest,outcome FROM release_check_execution WHERE action_id=?',
                                 (ident,)).fetchone()
                need(saved is not None and saved['outcome'] is not None,'RELEASE_CONTROLLER_ORIGINAL_PIN_REQUIRED')
                ctx=json.loads(saved['context']);outcome=json.loads(saved['outcome'])
                from .release_check_worker import delivery_checked
                need(ctx==entry['contextBinding'] and digest(ctx)==saved['context_digest']
                     and 'delivery' in outcome,'RELEASE_CONTROLLER_ORIGINAL_PIN_REQUIRED')
                history=delivery_checked(outcome['delivery'],ctx,outcome['receiptDigest'])
                # Returned still owns its holds and must not be used to
                # cut over an unresolved maintenance attempt.
                need(len(history['confirmed'])==4 and history['pending'] is None,
                     'RELEASE_CONTROLLER_ORIGINAL_PIN_REQUIRED')

    def entry(self,job):
        job=exact_job(job)
        e=self.inventory()[0].get(job['actionId'])
        need(e is not None and e['job']==job,ERROR)
        return e

    def normal(self):
        # Advisory host predecessor check. The three owning effects perform
        # independent fresh protected checks against actual mounted records.
        path=self.root.parents[1]/'GatewayReleases'/'maintenance-publication-v3.json'
        try:
            a=strict(read(path))
            return a['schema']=='fortis-successor-maintenance-publication-v2' and a['state']=='Committed' and a['record']['phase']=='NORMAL'
        except Exception:return False

    @contextmanager
    def admission(self,job,claims,stage):
        with self.boundary.hold():
            e=self.entry(job)
            recovery=stage.startswith('recover')
            allowed=('retired' not in e and 'acceptedRetirement' not in e and (stage!='continue-release' or e['intent'].get('schemaVersion')==2)
                and job['controllerSha256']==self.profile['controllerSha256']
                and claims['owner']==self.profile['owner'] and claims['actor']==self.profile['actor']
                and (claims['issuedAt']<=int(time.time())<claims['expiresAt'] or
                     (e['intent'].get('schemaVersion')==2 and stage in ('claim','before-launch')
                      and claims['stage']=='accept'))
                and self.normal() and self.boundary.no_unresolved_shell()
                and self._resource_candidate() is None and self._preparation_candidate() is None
                and (recovery or self.inventory()[1].get(job['releaseId'])==job['actionId'])
                and (recovery or self.profile.get('phaseMode')=='portal' or console_available()))
            if allowed and self.store is not None:
                with self.store.db(readonly=True) as d:
                    allowed=not self.store.delivery_unresolved(d)
            yield allowed is True

    def durable_preparation(self,job):return self.entry(job)['intent'].get('schemaVersion')==2

    def resolve(self,job):return self.entry(job)['contextBinding']

    def _claims(self,job,mode):
        with self.store.db() as d:
            row=self.store.row(d,job['actionId'])
            need(row is not None and row['digest']==digest(job),ERROR)
            if mode=='Recover':
                r=d.execute('SELECT proof FROM release_recoveries WHERE action_id=? ORDER BY rowid DESC LIMIT 1',(job['actionId'],)).fetchone()
                need(r is not None,ERROR);proof=json.loads(r['proof']);claims=proof['claims']
            else:
                claims=json.loads(row['claims'])
                need(claims['stage']=='accept',ERROR)
                proof={'claims':claims,'mac':hmac.new(self.key,DOMAIN+canonical(claims),hashlib.sha256).hexdigest()}
            return claims,proof

    def _write_launch(self,job,mode):
        e=self.entry(job);c,proof=self._claims(job,mode)
        auth={**{k:c[k] for k in ('owner','actor','approvalId','admissionDigest','decisionDigest')},
              'job':job,'manifest':e['manifest'],'handoffProof':proof}
        if e['intent'].get('schemaVersion')==2:
            from .release_handoff import verify_proof
            retained=self.root/('check-admission-'+job['actionId']+'.json')
            if mode=='Check':
                need(not retained.exists(),'RELEASE_EFFECT_ADMISSION_ALREADY_ISSUED')
                auth['effectProof']=self.store.issue_check_effect(job,e['contextBinding'])
                # Exclusive creation; a partial write is UNKNOWN, not a
                # license to issue another effect permit.
                fd=os.open(retained,os.O_CREAT|os.O_EXCL|os.O_WRONLY|getattr(os,'O_BINARY',0),0o600)
                with os.fdopen(fd,'wb') as f:f.write(canonical(auth));f.flush();os.fsync(f.fileno())
                need(strict(read(retained))==auth,ERROR)
            elif retained.exists():
                saved=strict(read(retained))
                exact(saved,('owner','actor','approvalId','admissionDigest','decisionDigest','job','manifest','handoffProof','effectProof'))
                need(all(saved[k]==auth[k] for k in ('owner','actor','approvalId','admissionDigest','decisionDigest','job','manifest')),ERROR)
                for field,stage in (('handoffProof','accept'),('effectProof','effect')):
                    proof_saved=saved[field];historical=verify_proof(job,proof_saved,self.key,stage=stage,
                        now=proof_saved['claims']['issuedAt'])
                    need(all(historical[k]==auth[k] for k in ('owner','actor','approvalId','admissionDigest','decisionDigest')),ERROR)
                auth['effectProof']=saved['effectProof']
                if mode!='Recover':need(saved==auth,ERROR)
            else:
                need(mode=='Recover','RELEASE_ORIGINAL_EFFECT_ADMISSION_REQUIRED')
        path=self.root/('launch-'+job['actionId']+'.json')
        # Existing owner-private root ACL is inherited by a new file.
        # The stock Read-Private checks owner and directory protection.
        temp=self.root/('launch-'+job['actionId']+'-'+uuid.uuid4().hex+'.tmp')
        need(not temp.exists(),ERROR)
        fd=os.open(temp,os.O_CREAT|os.O_EXCL|os.O_WRONLY|getattr(os,'O_BINARY',0),0o600)
        try:
            with os.fdopen(fd,'wb') as f:
                f.write(canonical({'schemaVersion':1,'mode':mode,'authorization':auth}));f.flush();os.fsync(f.fileno())
            os.replace(temp,path)
        finally:
            if temp.exists():temp.unlink()
        return path

    def _call(self,job,mode,lifetime):
        self.entry(job)
        need(job['controllerSha256']==self.profile['controllerSha256'],
             'RELEASE_CONTROLLER_ORIGINAL_PIN_REQUIRED')
        interactive=(mode in ('Recover','Resume') or
                     (self.profile.get('phaseMode')!='portal' and mode in ('Check','Apply','Backup','Promote')))
        if mode in ('Check','Recover','Resume','Settle'):
            self._write_launch(job,mode)
        env={k:v for k,v in os.environ.items() if not any(x in k.upper() for x in
              ('TOKEN','SECRET','PASSWORD','FORTIS_','GITHUB_','GH_','AUTH','KEY'))}
        argv=[powershell(),'-NoLogo','-NoProfile','-File',str(self.controller),'-Action',
              ('SettleOrdinaryMaterial' if mode=='MaterialSettlement' else mode if mode in ('Apply','Backup','Promote') else 'Check'),
              '-HandoffMode',mode,'-HandoffActionId',job['actionId']]
        if mode in ('Apply','Backup','Promote'):
            history=self.worker._delivery_outcome(job['actionId'])['delivery']
            need(history['pending']==mode and self._phase_gate(job,self.resolve(job),history)['state']=='RESERVED',ERROR)
            argv+=['-HandoffDeliveryId',history['gate']]
        return self._launch_result(argv,lifetime,env,interactive)

    def _launch_result(self,argv,lifetime,env,interactive):
        process=launch(argv,lifetime=lifetime,env=env,cwd=str(self.controller.parent),interactive=interactive)
        result=None
        # Stock prompt remains on the owner console; never synthesize stdin.
        # Keep draining until the original child exits; no shell 60s timeout.
        try:
            for line in iter(process.stdout.readline,b''):
                if line.startswith(b'FORTIS_HANDOFF_RESULT '):
                    need(result is None and len(line)<=MAX,ERROR)
                    result=strict(line[len(b'FORTIS_HANDOFF_RESULT '):])
                elif interactive:
                    print(line.decode('utf-8',errors='replace').rstrip(),flush=True)
            need(process.wait()==0 and result is not None,ERROR)
            return result
        finally:
            process.stdout.close()
            # On an exception after launch the child can still own the
            # inherited handle. Never mark this as a proven no-effect stop.

    def readiness(self,ident):
        e=self.inventory()[0].get(ident);need(e is not None,ERROR)
        with self.boundary.hold() as lifetime:
            job=e['job']
            need(self.inventory()[1].get(job['releaseId'])==ident and self.normal(),ERROR)
            # Do not even start the stock preflight if either existing
            # ledger is absent, damaged or contains a competing action.
            conflict=self.boundary.shell_conflict()
            if conflict is not None:return {'job':job,'shellConflict':conflict}
            with self.store.db(readonly=True) as db:
                need(self.store.ledger_complete(db) and not self.store.delivery_unresolved(db),'RELEASE_DELIVERY_UNRESOLVED')
                row=self.store.row(db,ident)
                if row is not None and row['state']=='RELEASED':
                    need(row['digest']==digest(job) and row['owner']==self.profile['owner']
                         and row['actor']==self.profile['actor'],ERROR)
                    return {'job':job,'releasedWait':True}
                need(not db.execute("SELECT 1 FROM release_actions WHERE state NOT IN "
                    "('STOP_BEFORE_EFFECT','CHECK_SEALED') AND NOT (id=? AND state='HELD') LIMIT 1",
                    (ident,)).fetchone(),'RELEASE_HANDOFF_UNRESOLVED')
            result=self._call(job,'Probe',lifetime)
            exact(result,('job','artifacts','rootsReady','upstreamsReady','prepared'))
            need(result['job']==job,ERROR)
            return {**result,'quiescence':self.boundary.no_unresolved_shell(),
                    'ownerGateAvailable':self.profile.get('phaseMode')=='portal' or console_available(),
                    **({'ownerGateMode':self.profile['phaseMode']} if 'phaseMode' in self.profile else {})}

    def evidence(self,ident):
        e=self.inventory()[0].get(ident);need(e is not None,ERROR)
        with self.boundary.hold() as lifetime:
            # Evidence is passive and may be needed after a failure. But
            # a missing/damaged release ledger is not permission to probe
            # a replacement context or report an original receipt.
            with self.store.db(readonly=True) as d:
                row=self.store.row(d,ident) or self.store.history(d,ident)
                need(row is not None and row['digest']==digest(e['job']),ERROR)
            # For a completed historical delivery, read immutable stock
            # records instead of executing a different controller with old
            # launch pins. The Portal independently checks both Registry
            # begin/completion receipts. Current live phase is not asserted.
            if e['job']['controllerSha256']!=self.profile['controllerSha256']:
                result=self._historical_evidence(e)
            else:
                result=self._call(e['job'],'Evidence',lifetime)['evidence']
            with self.store.db(readonly=True) as d:
                row=self.store.row(d,ident) or self.store.history(d,ident)
                need(row is not None,ERROR)
                mapping=d.execute('SELECT outcome FROM release_check_execution WHERE action_id=?',(ident,)).fetchone()
                if mapping and mapping[0]:
                    outcome=json.loads(mapping[0])
                    delivery=outcome.get('delivery')
                    if delivery is not None:result['delivery']=delivery
                link=self.store.replacement_for(d,row)
                if link is not None:
                    old=self.inventory()[0].get(link['priorActionId'])
                    need(old is not None and digest(old['job'])==link['priorJobDigest'],ERROR)
                    archive=strict(read(self.root.parents[1]/'GatewayReleases'/('maintenance-unused-'+link['priorAttemptId']+'.json')))
                    need(digest(archive)==link['priorArchiveDigest'],ERROR)
                    result['previous']={k:old[k] for k in ('job','manifest','intent')}
                    result['previous']['archive']=archive
                    if 'retirementDigest' in link:
                        result['previous']['acceptedRetirement']=old['acceptedRetirement']
            return result

    def _historical_evidence(self,entry):
        job=entry['job'];ctx=entry['contextBinding']
        base=self.root.parents[1]/'GatewayReleases'
        source_raw=read(base/ctx['sourceRunId']/'record.json')
        source=strict(source_raw)
        need(source['runtime']['runId']==ctx['sourceRunId'] and hashlib.sha256(
             source_raw).hexdigest()==ctx['sourceRecordDigest'],
             'RELEASE_CONTROLLER_HISTORY_UNCONFIRMED')
        context=strict(read(base/('maintenance-'+ctx['sourceRunId']+'.json')))
        auth=context['checkAuthorization']
        need(context['intent']==entry['intent'] and context['intentDigest']==ctx['intentDigest']
             and context['pairDigest']==ctx['pairDigest']
             and context['begin'] is not None and context['payload'] is not None
             and auth['job']==job and auth['manifest']==entry['manifest'],
             'RELEASE_CONTROLLER_HISTORY_UNCONFIRMED')
        raw=read(base/('image-check-'+ctx['attemptId'].replace('-',''))/'record.json')
        with self.store.db(readonly=True) as db:
            row=self.store.row(db,job['actionId'])
            need(row is not None and row['state']=='CHECK_SEALED','RELEASE_CONTROLLER_HISTORY_UNCONFIRMED')
            saved=db.execute('SELECT outcome FROM release_check_execution WHERE action_id=?',(job['actionId'],)).fetchone()
            need(saved is not None and saved[0] is not None,'RELEASE_CONTROLLER_HISTORY_UNCONFIRMED')
            outcome=json.loads(saved[0])
            need(hashlib.sha256(raw).hexdigest()==outcome['receiptDigest'],
                 'RELEASE_CONTROLLER_HISTORY_UNCONFIRMED')
            check=strict(raw)
            need(check['schema']=='fortis-extension-image-check-v1' and check['phase']=='Ready'
                 and check['binding']['ordinaryIntentDigest']==ctx['intentDigest']
                 and check['maintenanceSeal']['handoffHistory']['authorization']==auth,
                 'RELEASE_CONTROLLER_HISTORY_UNCONFIRMED')
        return {'job':job,'manifest':entry['manifest'],'context':context,'observedRunId':ctx['sourceRunId']}

    def invoke(self,job,context,permit,*,lifetime):
        # The stock owning peer enforces each stage under its own exclusion.
        # The callback is not substituted for that check. Before dispatch
        # the worker already bound the immutable mapping in its ledger.
        need(self.resolve(job)==context,ERROR)
        return self._call(job,'Check',lifetime)

    def readback(self,job,context):
        need(self.resolve(job)==context,ERROR)
        try:
            with self.boundary.hold() as lifetime:return self._call(job,'Evidence',lifetime)['outcome']
        except Exception:return None

    def delivery_evidence(self,job,context,*,lifetime):
        need(self.resolve(job)==context,ERROR)
        try:return self._call(job,'DeliveryEvidence',lifetime)
        except Exception:return None

    def _phase_gate(self,job,context,history):
        ident=history['gate']
        need(matches(UUID,ident) and self.resolve(job)==context,ERROR)
        path=self.root/('delivery-'+job['actionId']+'-'+ident+'.json')
        row=strict(read(path))
        exact(row,('schemaVersion','gateId','jobDigest','intentDigest','action','predecessor','state'))
        need(type(row['schemaVersion']) is int and row['schemaVersion'] in (1,2)
             and row['gateId']==ident and row['jobDigest']==digest(job)
             and row['intentDigest']==context['intentDigest']
             and row['action']==history['pending'] and row['predecessor']==history['confirmed'][-1]
             and (row['state'] in ('RESERVED','DECLINED_BEFORE_EFFECT','EFFECT_ADMITTED')
                  or (row['schemaVersion']==2 and row['state']=='AUTHORIZED_BEFORE_EFFECT')),ERROR)
        return row

    def reserve_delivery(self,job,context,action,predecessor,*,lifetime):
        need(self.resolve(job)==context and action in ('Apply','Backup','Promote'),ERROR)
        ident=str(uuid.uuid4())
        path=self.root/('delivery-'+job['actionId']+'-'+ident+'.json')
        row=dict(schemaVersion=2,gateId=ident,jobDigest=digest(job),intentDigest=context['intentDigest'],
                 action=action,predecessor=predecessor,state='RESERVED')
        # A partial/orphan file cannot admit an effect. Only the exact gate
        # subsequently committed in the existing delivery ledger is usable.
        fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|getattr(os,'O_BINARY',0),0o600)
        with os.fdopen(fd,'wb') as f:
            f.write(canonical(row));f.flush();os.fsync(f.fileno())
        self._phase_gate(job,context,{'gate':ident,'pending':action,'confirmed':[predecessor]})
        return ident

    def unused_delivery(self,job,context,history,*,lifetime):
        row=self._phase_gate(job,context,history)
        if row['schemaVersion']==2 and row['state']=='AUTHORIZED_BEFORE_EFFECT':
            # The stock v2 controller cannot begin external phase effects
            # before persisting and re-reading EFFECT_ADMITTED. The worker
            # has already checked the unchanged predecessor under the lease.
            # Do not discard any existing original private recovery intent.
            base=self.root.parents[1]/'GatewayReleases'
            anchor=strict(read(base/'maintenance-publication-v3.json'))
            expected={'Apply':'CHECK_SEALED','Backup':'STAGED_TARGET_FROZEN','Promote':'BACKUP_FROZEN'}
            if (anchor['state']!='Committed' or anchor['record']['phase']!=expected[row['action']]
                    or anchor['record']['attempt']['attemptId']!=context['attemptId']):return None
            if row['action']=='Apply':
                # New stock Apply uses the original attempt UUID as runId.
                # Any directory (including an orphaned partial record) is
                # retained and needs original recovery, never a new attempt.
                path=base/context['attemptId'].replace('-','')
                if path.exists() or path.is_symlink():return None
            return 'UNUSED_BEFORE_EFFECT'
        return {'RESERVED':'UNUSED_BEFORE_EFFECT',
                'DECLINED_BEFORE_EFFECT':'DECLINED_BEFORE_EFFECT'}.get(row['state'])

    def advance_delivery(self,job,context,mode,*,lifetime):
        need(self.resolve(job)==context and mode in ('Apply','Backup','Promote')
             and (self.profile.get('phaseMode')=='portal' or console_available()),ERROR)
        return self._call(job,mode,lifetime)

    def settle_pending(self,job,context,*,lifetime):
        need(self.resolve(job)==context,ERROR)
        return self._call(job,'Settle',lifetime)

    def validate_drift_absence(self,job,proof):
        e=self.entry(job);old=e['manifest']['checkpoint'];cp=proof['checkpoint']
        h=proof['holdSnapshot'];normal=e['intent']['normal']
        return (proof['exactPredecessor'] is False and cp['profileDigest']==old['profileDigest']
                and cp['snapshotRevision']>old['snapshotRevision']
                and cp['sourceRevision']>=old['sourceRevision']
                and cp['snapshotRevision']-cp['sourceRevision']>=old['snapshotRevision']-old['sourceRevision']
                and cp['eventDigest']!=old['eventDigest'] and h['instanceId']==normal['registryInstanceId']
                and h['scopeDigest']==normal['scopeDigest'] and h['holds']==[])

    def recover_unused(self,job,context,permit,*,lifetime):
        need(self.resolve(job)==context and permit(context) is True,ERROR)
        return self._call(job,'Recover',lifetime)

    def resume(self,job,context,*,lifetime):
        need(self.resolve(job)==context,ERROR)
        return self._call(job,'Resume',lifetime)

    def drift_predecessor(self,job):
        # Resolve the current immutable publication before the ledger
        # transaction. inventory() independently verifies the terminal
        # ledger/archive/marker chain, including prior non-current entries.
        return self.entry(job).get('driftPredecessor')

    def validate_replacement(self,job,context,link):
        e=self.entry(job);old=self.inventory()[0].get(link['priorActionId'])
        need(old is not None and digest(old['job'])==link['priorJobDigest'],ERROR)
        archive=self.root.parents[1]/'GatewayReleases'/('maintenance-unused-'+link['priorAttemptId']+'.json')
        saved=strict(read(archive))
        if 'retirementDigest' in link:
            marker=old['acceptedRetirement']
            need(e['driftPredecessor']=={k:link[k] for k in ('priorActionId','priorAttemptId','retirementDigest')}
                 and digest(marker)==link['retirementDigest'] and marker['proof']['archive']==saved,ERROR)
            return digest(saved)==link['priorArchiveDigest'] and digest(saved['absence'])==link['priorReceiptDigest']
        need(e['replacementAttemptId']==old['contextBinding']['attemptId']==link['priorAttemptId']
             and digest(e['replacement'])==link['priorReceiptDigest'],ERROR)
        return digest(saved)==link['priorArchiveDigest'] and saved['absence']==e['replacement']

    def bind(self,shell):
        self.store=ReleaseHandoffStore(self.root/'release.sqlite',key=self.key,admission=self.admission,
                    boundary=self.boundary,ledger_pin=self.release_pin)
        self.boundary.bind(self.store,shell)
        self.store.drift_predecessor=self.drift_predecessor
        with self.boundary.hold():
            self.inventory()
            if self.shell_observation is not None:self.legacy_ledger.settle_pending()
        self.worker=ReleaseCheckWorker(self.store,self)
        return ReleaseHTTPBinding(self.store,self.bearer,self.profile['owner'],self.profile['actor'],self)

    def _unselected_release(self,db,actions,current,release):
        if release in current:return False
        entries=[e for e in actions.values() if e['job']['releaseId']==release]
        rows=[r for table in ('release_actions','release_action_history')
              for r in db.execute('SELECT * FROM '+table+' WHERE release_id=?',(release,))]
        if not rows:return all('retired' in e for e in entries)
        if not entries or 'acceptedRetirement' not in entries[-1]:return False
        for row in rows:
            e=actions.get(row['id'])
            if e is None or e['job']!=json.loads(row['job']):return False
            self.store.protected_stop(db,row)
        return bool(self.store.row(db,entries[-1]['job']['actionId']))

    def status_release(self,release):
        actions,current=self.inventory()
        result=self.store.status_release(release,owner=self.profile['owner'],actor=self.profile['actor'])
        if result.get('actionId') in actions and 'acceptedRetirement' in actions[result['actionId']]:
            need(current.get(release)!=result['actionId'],ERROR)
            # No current accepted row yet. A prior same-checkpoint STOP
            # without accepted retirement remains visible as before.
            result={'releaseId':release,'state':'NOT_FOUND'}
        need(self.inventory()==(actions,current),ERROR)
        return result

    def _resume_preparation(self,release,lifetime):
        need(matches(UUID,release),ERROR)
        env={k:v for k,v in os.environ.items() if not any(x in k.upper() for x in
              ('TOKEN','SECRET','PASSWORD','FORTIS_','GITHUB_','GH_','AUTH','KEY'))}
        # Only the existing owning lease and complete original ledgers can
        # attest to an unpublished preparation. The stock controller also
        # checks the exact two-inventory base and absence of pending bytes.
        # This is not a CHECK or a permission to repeat a resource effect.
        actions,current=self.inventory()
        if release not in current:
            with self.store.db(readonly=True) as db:
                need(self.store.ledger_complete(db) and self._unselected_release(db,actions,current,release),ERROR)
            path=self.root.parents[1]/'GatewayReleases'/('ordinary-preparation-'+release+'.json')
            env['FORTIS_ORDINARY_UNPUBLISHED_PREPARATION']=hashlib.sha256(read(path)).hexdigest()
        argv=[powershell(),'-NoLogo','-NoProfile','-File',str(self.controller),'-Action',
              'ResumeOrdinaryPreparation','-OrdinaryReleaseId',release]
        return self._launch_result(argv,lifetime,env,False)

    def _preparation_candidate(self):
        base=self.root.parents[1]/'GatewayReleases'
        records=list(base.glob('ordinary-preparation-*.json'))
        if not records:return None
        actions,current=self.inventory()
        need(len(records)<=4096,ERROR)
        incomplete=[]
        for path in records:
            release=path.name[len('ordinary-preparation-'):-5]
            need(matches(UUID,release),ERROR)
            record=strict(read(path))
            if record['phase'] not in ('PREPARING','PREPARED'):continue
            if release in current:
                ident=current[release]
                need(record['phase']=='PREPARED',ERROR)
                if record['prepared']['checkMaterial']['executor']==actions[ident]:
                    incomplete.append((release,actions[ident]['job']))
                else:
                    # Before the Windows-first replacement pointer moves,
                    # resume only the durable new record from the exact old
                    # terminal action. Never mint a second replacement.
                    proof=record.get('replacement')
                    need(proof is not None and proof['status']['actionId']==ident,ERROR)
                    with self.store.db(readonly=True) as db:
                        fresh=self._protected_replacement_proofs(db,actions,current)
                    need({k:v for k,v in proof.items() if k!='archive'} in fresh
                         and digest(proof['archive'])==proof['status']['controllerOutcome']['archiveDigest'],ERROR)
                    incomplete.append((release,None))
            else:
                need(record['schema']=='fortis-ordinary-preparation-publication-v1'
                     and record['pins']['releaseId']==release,ERROR)
                incomplete.append((release,None))
        need(len(incomplete)<=1,'RELEASE_PREPARATION_ORIGINAL_UNRESOLVED')
        return incomplete[0] if incomplete else None

    @staticmethod
    def _resource_record(path):
        # The stock writer records CANCELLED only after its exact
        # positive prefix readback. Validate that retained disposition
        # on BOTH startup/cutover and candidate discovery, without
        # running a superseded controller or inferring absent effects.
        release=path.name[len('ordinary-resources-'):-5]
        record=strict(read(path))
        need(matches(UUID,release) and record['schema']=='fortis-ordinary-resource-preparation-v1'
             and record['candidate']['releaseId']==release
             and record['phase'] in ('RESOURCING','READY','PUBLISHED','CANCELLED'),ERROR)
        if record['phase']=='CANCELLED':
            new=record['supersededBy'];old=record['candidate']
            roles=('gateway-image','registry-image','registry-prepared','registry-config',
                   'registry-state','registry-backup','validator','socket','evidence',
                   'gateway-prepared','gateway-reader','registry-keys','gateway-keys','initialize-roots')
            steps=record['steps']
            need(matches(UUID,new['releaseId']) and new['releaseId']!=release
                 and type(new['sourceRevision']) is int and type(old['sourceRevision']) is int
                 and new['sourceRevision']>old['sourceRevision']
                 and matches(SHA,new['sourceSha']) and matches(SHA,old['sourceSha'])
                 and new['sourceSha']!=old['sourceSha']
                 and matches(HEX,old['normalDigest']) and new['normalDigest']==old['normalDigest']
                 and matches(HEX,record['controllerSha256']) and matches(HEX,record['sourceRecordDigest'])
                 and matches(UUID,record['targetNonce']) and type(steps) is list
                 and tuple(step['role'] for step in steps)==roles[:len(steps)]
                 and all(step['state']=='CONFIRMED' and type(step['receipt']) is dict and bool(step['receipt'])
                         or step['state']=='RESERVED' and i==len(steps)-1 and step['receipt'] is None
                         for i,step in enumerate(steps)),ERROR)
        return record

    def _resource_candidate(self):
        base=self.root.parents[1]/'GatewayReleases'
        paths=list(base.glob('ordinary-resources-*.json'))
        need(len(paths)<=4096,ERROR)
        incomplete=[]
        for path in paths:
            release=path.name[len('ordinary-resources-'):-5]
            record=self._resource_record(path)
            if record['phase'] not in ('PUBLISHED','CANCELLED'):incomplete.append(release)
        need(len(incomplete)<=1,'RELEASE_PREPARATION_ORIGINAL_UNRESOLVED')
        return incomplete[0] if incomplete else None

    def _unused_preparation_proofs(self,db,actions,current):
        # Caller holds original host exclusion and validated existing
        # physical/logical release ledger. Absence of a transport row is
        # NOT the proof; this snapshot + exclusion + HMAC + current-pointer
        # retirement prevent any accepted/late dispatch of this exact job.
        need(self.store.ledger_complete(db),ERROR)
        now=int(time.time());proofs=[]
        for release,ident in sorted(current.items()):
            entry=actions[ident];job=entry['job']
            if 'replacement' in entry or 'driftPredecessor' in entry or job['controllerSha256']!=self.profile['controllerSha256']:continue
            if any(db.execute('SELECT 1 FROM '+table+' WHERE release_id=? LIMIT 1',
                    (release,)).fetchone() for table in ('release_actions','release_action_history')):continue
            claims={'schemaVersion':1,'releaseId':release,'actionId':ident,'jobDigest':digest(job),
                    'ledgerPinDigest':digest(self.release_pin),'issuedAt':now,'expiresAt':now+60}
            proofs.append({'claims':claims,'mac':hmac.new(self.key,PREPARATION_RETIRE_DOMAIN+
                           canonical(claims),hashlib.sha256).hexdigest()})
        return proofs

    def _terminal_proof(self,db,entry,row):
        job=entry['job']
        ctx,outcome=self.store.protected_stop(db,row)
        need(row['digest']==digest(job) and ctx==entry['contextBinding']
             and row['owner']==self.profile['owner'] and row['actor']==self.profile['actor'],ERROR)
        archive=strict(read(self.root.parents[1]/'GatewayReleases'/('maintenance-unused-'+ctx['attemptId']+'.json')))
        need(digest(archive)==outcome['archiveDigest'] and archive['absence']==outcome['absence'],ERROR)
        status={**self.store.public(row),'stopReason':'PROTECTED_UNUSED','contextBinding':ctx,
                'controllerOutcome':{k:v for k,v in outcome.items() if k!='absence'}}
        claims={'schemaVersion':1,'jobDigest':digest(job),'ledgerPinDigest':digest(self.release_pin),
                'statusDigest':digest(status)}
        return {'claims':claims,'status':status,'mac':hmac.new(self.key,REPLACEMENT_DOMAIN+
                       canonical(claims),hashlib.sha256).hexdigest()}

    def _protected_replacement_proofs(self,db,actions,current):
        # Durable original terminal receipt, not a launch permit. The stock
        # producer separately reads the original Registry absence and current
        # preparation authority. A missing row is never terminal evidence.
        need(self.store.ledger_complete(db),ERROR)
        proofs=[]
        for release,ident in sorted(current.items()):
            row=self.store.row(db,ident)
            if row is None or row['state']!='STOP_BEFORE_EFFECT' or row['stop_reason']!='PROTECTED_UNUSED':continue
            entry=actions[ident];job=entry['job']
            if job['controllerSha256']!=self.profile['controllerSha256']:continue
            proof=self._terminal_proof(db,entry,row)
            if 'replacement' in entry:
                current_archive=strict(read(self.root.parents[1]/'GatewayReleases'/('maintenance-unused-'+entry['contextBinding']['attemptId']+'.json')))
                if current_archive['context'] is None:
                    link=self.store.replacement_for(db,row)
                    need(link is not None and 'retirementDigest' not in link,ERROR)
                    prior=self.store.history(db,link['priorActionId'])
                    need(prior is not None,ERROR)
                    previous=actions[prior['id']]
                    previous_archive=strict(read(self.root.parents[1]/'GatewayReleases'/('maintenance-unused-'+link['priorAttemptId']+'.json')))
                    if previous_archive['context'] is not None:
                        proof['contextPredecessor']={'link':link,'proof':self._terminal_proof(db,previous,prior)}
            proofs.append(proof)
        return proofs

    def prepare_registered(self):
        # The stock producer is the only resource writer. Its durable step
        # prefix is read before each effect; DISPATCHED can only be settled
        # through positive original readback, never another create/build.
        if self.profile.get('preparationMode')!='automatic':return
        release=self._resource_candidate()
        if self._preparation_candidate() is not None:return
        try:
            with self.boundary.hold() as lifetime:
                need(self._resource_candidate()==release and self._preparation_candidate() is None,ERROR)
                if not self.normal() or not self.boundary.no_unresolved_shell():return
                actions,current=self.inventory()
                with self.store.db(readonly=True) as db:
                    if (not self.store.ledger_complete(db) or self.store.delivery_unresolved(db)
                        or db.execute("SELECT 1 FROM release_actions WHERE state NOT IN "
                                      "('STOP_BEFORE_EFFECT','CHECK_SEALED') LIMIT 1").fetchone()):return
                    if release is not None:
                        # A resource-only prefix must never hide an actual
                        # host action. Published material settlement remains
                        # a distinct original-readback route.
                        prep=self.root.parents[1]/'GatewayReleases'/('ordinary-preparation-'+release+'.json')
                        if not prep.exists():
                            need(self._unselected_release(db,actions,current,release),ERROR)
                    retirement_proofs=self._unused_preparation_proofs(db,actions,current) if release is None else []
                    replacement_proofs=self._protected_replacement_proofs(db,actions,current) if release is None else []
                env={k:v for k,v in os.environ.items() if not any(x in k.upper() for x in
                      ('TOKEN','SECRET','PASSWORD','FORTIS_','GITHUB_','GH_','AUTH','KEY'))}
                env['FORTIS_ORDINARY_RETIREMENTS']=canonical(retirement_proofs).decode()
                env['FORTIS_ORDINARY_REPLACEMENTS']=canonical(replacement_proofs).decode()
                result=self._launch_result([powershell(),'-NoLogo','-NoProfile','-File',str(self.controller),
                    '-Action','PrepareRegisteredOrdinary'],lifetime,env,False)
                if result=={'state':'NONE','deploymentAuthorized':False}:
                    self._source_wait=None
                    return
                if result.get('state')=='RETIRED_PREPARATION':
                    exact(result,('state','releaseId','actionId','deploymentAuthorized'))
                    retired,live=self.inventory();entry=retired[result['actionId']]
                    need(release is None and entry['job']['releaseId']==result['releaseId']
                         and result['releaseId'] not in live and ('retired' in entry or 'acceptedRetirement' in entry)
                         and result['deploymentAuthorized'] is False,ERROR)
                    self._source_wait=None
                    self._preparation_diagnostics.pop(result['releaseId'],None)
                    return
                if result.get('state')=='SUPERSEDED':
                    exact(result,('state','releaseId','deploymentAuthorized'))
                    need(release is not None and result['releaseId']==release
                         and result['deploymentAuthorized'] is False
                         and self._resource_candidate() is None,ERROR)
                    self._source_wait=None
                    self._preparation_diagnostics.pop(release,None)
                    return
                if result.get('state')=='WAIT_SOURCE':
                    exact(result,('state','releaseId','sourceWait','deploymentAuthorized'))
                    wait=result['sourceWait']
                    exact(wait,('requiredSha','observedSha','condition'))
                    need(result['deploymentAuthorized'] is False and matches(UUID,result['releaseId'])
                         and (release is None or release==result['releaseId'])
                         and matches(SHA,wait['requiredSha'])
                         and (wait['observedSha'] is None or matches(SHA,wait['observedSha']))
                         and wait['condition'] in ('MISSING','UNKNOWN','DIRTY','OFF_MAIN','STALE','ORIGIN_CHANGED','PIN_CHANGED'),ERROR)
                    self._source_wait=(result['releaseId'],wait)
                    return
                self._source_wait=None
                exact(result,('state','releaseId','actionId','deploymentAuthorized'))
                need(result['state']=='PUBLISHED' and result['deploymentAuthorized'] is False
                     and matches(UUID,result['releaseId']) and matches(UUID,result['actionId'])
                     and (release is None or release==result['releaseId'])
                     and self.inventory()[1].get(result['releaseId'])==result['actionId'],ERROR)
                self._preparation_diagnostics.pop(result['releaseId'],None)
        except Exception:
            self._source_wait=None
            original=self._resource_candidate()
            if original is not None:self._preparation_diagnostics[original]='PREPARATION_ORIGINAL_READBACK_REQUIRED'
            raise

    def _preparation_status(self,release):
        # Scoped private read. No controller call, no grant or wake on GET.
        need(matches(UUID,release),ERROR)
        path=self.root.parents[1]/'GatewayReleases'/('ordinary-preparation-'+release+'.json')
        if not path.exists():
            wait=self._source_wait
            resource=path.with_name('ordinary-resources-'+release+'.json')
            if resource.exists():
                row=strict(read(resource))
                need(row['candidate']['releaseId']==release and row['phase'] in ('RESOURCING','READY','CANCELLED'),ERROR)
                if row['phase']=='CANCELLED':
                    return {'releaseId':release,'state':'SUPERSEDED','reason':'PREPARATION_SUPERSEDED'}
                if wait is not None and wait[0]==release:
                    need(row['candidate'].get('sourceCursor',row['candidate']['sourceSha'])==wait[1]['requiredSha'],ERROR)
                    return {'releaseId':release,'state':row['phase'],
                            'reason':'PREPARATION_WAIT_EXACT_SOURCE','sourceWait':wait[1]}
                return {'releaseId':release,'state':row['phase'],
                        'reason':self._preparation_diagnostics.get(release,'PREPARATION_ORIGINAL_READBACK_REQUIRED')}
            if wait is not None and wait[0]==release:
                return {'releaseId':release,'state':'NOT_STARTED','reason':'PREPARATION_WAIT_EXACT_SOURCE','sourceWait':wait[1]}
            return {'releaseId':release,'state':'NOT_STARTED','reason':'CHECK_MATERIAL_NOT_PRODUCED'}
        record=strict(read(path))
        need(record['schema']=='fortis-ordinary-preparation-publication-v1'
             and record['pins']['releaseId']==release
             and record['phase'] in ('PREPARING','PREPARED','PUBLISHED'),ERROR)
        reason=None
        if record['phase']!='PUBLISHED':
            reason=self._preparation_diagnostics.get(release,'PREPARATION_ORIGINAL_READBACK_REQUIRED')
        return {'releaseId':release,'state':record['phase'],'reason':reason}

    def preparation_status(self,release):
        result=self._preparation_status(release)
        if result['state'] in ('PUBLISHED','SUPERSEDED'):return result
        try:
            with self.boundary.hold():
                conflict=self.boundary.shell_conflict()
                if conflict is not None:
                    result.pop('sourceWait',None)
                    result.update(reason='PREPARATION_WAIT_SHELL',shellConflict=conflict)
        except Exception:
            # Busy status is advisory, never a new approval.
            pass
        return result

    def settle_materials(self):
        # Runs even if Gateway cannot load its strict inventory. Only an
        # exact retained original is eligible. Mark possible dispatch
        # before the stock call; a lost ACK is not a transient preflight.
        candidate=self._preparation_candidate()
        if candidate is None:return
        release,_=candidate
        attempted=False
        try:
            with self.boundary.hold() as lifetime:
                need(self._preparation_candidate()==candidate,'RELEASE_PREPARATION_ORIGINAL_UNRESOLVED')
                if not self.normal():
                    raise ReleaseDenied('PREPARATION_WAIT_MAINTENANCE')
                if not self.boundary.no_unresolved_shell():
                    raise ReleaseDenied('PREPARATION_WAIT_SHELL')
                with self.store.db(readonly=True) as db:
                    if (not self.store.ledger_complete(db) or self.store.delivery_unresolved(db)
                        or db.execute("SELECT 1 FROM release_actions WHERE state NOT IN "
                                      "('STOP_BEFORE_EFFECT','CHECK_SEALED') LIMIT 1").fetchone()):
                        raise ReleaseDenied('PREPARATION_WAIT_RELEASE')
                release,job=candidate
                self._preparation_diagnostics[release]='PREPARATION_ORIGINAL_READBACK_REQUIRED'
                attempted=True
                if job is not None:
                    result=self._call(job,'MaterialSettlement',lifetime)
                    need(result=={'releaseId':release,'actionId':job['actionId'],'state':'PUBLISHED',
                                  'deploymentAuthorized':False},ERROR)
                else:
                    base=self.root.parents[1]/'GatewayReleases'
                    original=read(base/('ordinary-preparation-'+release+'.json'))
                    result=self._resume_preparation(release,lifetime)
                    if result.get('state')=='RETIRED_UNPUBLISHED':
                        exact(result,('releaseId','state','deploymentAuthorized'))
                        pins=strict(original)['pins'];nonce=pins['targetNonce']
                        need(matches(UUID,nonce),ERROR)
                        archived=read(base/('ordinary-unpublished-preparation-'+nonce+'.json'))
                        resources=read(base/('ordinary-unpublished-resources-'+nonce+'.json'))
                        disposition=strict(read(base/('ordinary-unpublished-retirement-'+nonce+'.json')))
                        need(result['releaseId']==release and result['deploymentAuthorized'] is False
                             and archived==original
                             and disposition['schema']=='fortis-ordinary-unpublished-retirement-v1'
                             and disposition['releaseId']==release and disposition['targetNonce']==nonce
                             and disposition['preparationHash']==hashlib.sha256(original).hexdigest()
                             and disposition['resourceHash']==hashlib.sha256(resources).hexdigest()
                             and disposition['baseDigest']==strict(original)['baseDigest']
                             and disposition['deploymentAuthorized'] is False
                             and self._preparation_candidate() is None
                             and self._resource_candidate() is None
                             and release not in self.inventory()[1],ERROR)
                    else:
                        need(result['releaseId']==release and matches(UUID,result['actionId'])
                             and result['state']=='PUBLISHED' and result['deploymentAuthorized'] is False,ERROR)
                        actions,now=self.inventory()
                        need(now.get(release)==result['actionId'] and result['actionId'] in actions,ERROR)
                self._preparation_diagnostics.pop(release,None)
        except Exception as exc:
            code=str(exc)
            waits={'RELEASE_HOST_BUSY':'PREPARATION_WAIT_HOST_BUSY',
                   'RELEASE_HOST_BUSY_OR_LOCK_UNAVAILABLE':'PREPARATION_WAIT_HOST_BUSY',
                   'PREPARATION_WAIT_MAINTENANCE':'PREPARATION_WAIT_MAINTENANCE',
                   'PREPARATION_WAIT_SHELL':'PREPARATION_WAIT_SHELL',
                   'PREPARATION_WAIT_RELEASE':'PREPARATION_WAIT_RELEASE'}
            reason=waits.get(code) if not attempted else None
            self._preparation_diagnostics[release]=reason or 'PREPARATION_ORIGINAL_READBACK_REQUIRED'
            if reason:
                return False # positively no stock dispatch; bounded wake
            raise

    def delivery_diagnosis(self,result):
        # Only after the existing scoped ledger status. No host mutation,
        # no authorization and no inference of absence from missing files.
        ident=result['actionId']
        pending=result.get('deliveryOutcome',{}).get('pending')
        if pending not in ('Apply','Backup','Promote'):return None
        try:
            with self.boundary.hold():
                with self.store.db(readonly=True) as db:
                    row=self.store.row(db,ident)
                    need(row is not None and row['digest']==result['jobDigest'],ERROR)
                    job=exact_job(json.loads(row['job']))
                    history=self.worker._delivery_outcome(ident)['delivery']
                    need(history['pending']==pending,ERROR)
                    ctx=self.resolve(job)
                    if 'gate' not in history:return 'ORIGINAL_READBACK_REQUIRED'
                    gate=self._phase_gate(job,ctx,history)
                    if gate['state'] in ('RESERVED','DECLINED_BEFORE_EFFECT'):
                        return 'PREDECESSOR_READBACK_REQUIRED'
                    base=self.root.parents[1]/'GatewayReleases'
                    attempt=None
                    if pending=='Apply':
                        pointer=base/'attempt.json'
                        if not pointer.exists():return 'ORIGINAL_RECOVERY_RECORD_UNCONFIRMED'
                        attempt=strict(read(pointer))['record']
                    try:original_manual_recovery(self,self.store,db,pending,attempt)
                    except (ReleaseDenied,OSError,ValueError,TypeError,KeyError):
                        return 'ORIGINAL_RECOVERY_RECORD_UNCONFIRMED'
                    return 'ORIGINAL_RECOVERY_AVAILABLE'
        except ReleaseDenied as exc:
            if str(exc) in ('RELEASE_HOST_BUSY','RELEASE_HOST_BUSY_OR_LOCK_UNAVAILABLE'):return 'WAIT_HOST_BUSY'
            return 'ORIGINAL_READBACK_REQUIRED'
        except Exception:return 'ORIGINAL_READBACK_REQUIRED'

    def _delivery_wake(self,ident):
        # A file stamp only wakes a passive owning readback. It is never
        # evidence of completion, no-effect, authority, or quiescence.
        base=self.root.parents[1]/'GatewayReleases'
        paths=[base/'maintenance-publication-v3.json',base/'attempt.json',
               base/'current.json',base/'primary-backup.json']
        with self.store.db(readonly=True) as db:
            row=db.execute('SELECT outcome FROM release_check_execution WHERE action_id=?',(ident,)).fetchone()
            if row and row[0]:
                history=json.loads(row[0]).get('delivery',{})
                if len(history.get('confirmed',[]))==4 or 'returned' in history:return None
                gate=history.get('gate')
                if gate and matches(UUID,gate):paths.append(self.root/('delivery-'+ident+'-'+gate+'.json'))
        stamps=[]
        for path in paths:
            try:
                st=path.stat()
                stamps.append((st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns))
            except OSError:stamps.append(None)
        return tuple(stamps)

    def consume(self,stop):
        # Passive readback on original durable transition, not automatic
        # phase retry. A bounded periodic readback also catches a changed
        # health/receipt with no pointer write after manual recovery.
        observed={}
        # Only known pre-dispatch waits can wake automatically. A possible
        # stock dispatch requires explicit original recovery or a restart;
        # the stock path validates retained prefixes before any write.
        next_material_read=0
        while not stop.wait(.5):
            try:
                if time.monotonic()>=next_material_read:
                    next_material_read=time.monotonic()+30
                    try:
                        candidate=self._preparation_candidate()
                        if candidate is not None and self._preparation_diagnostics.get(candidate[0])!='PREPARATION_ORIGINAL_READBACK_REQUIRED':
                            self.settle_materials()
                        elif candidate is None:self.prepare_registered()
                    except Exception:
                        pass # keep original diagnostic, never blind retry
                with self.store.db() as d:
                    rows=list(d.execute("SELECT id,state FROM release_actions WHERE state!='STOP_BEFORE_EFFECT' ORDER BY rowid"))
                for ident,state in rows:
                    if stop.is_set():return
                    if state=='CHECK_SEALED':
                        wake=self._delivery_wake(ident)
                        if wake is None:continue
                        last=observed.get(ident)
                        if last and last[0]==wake and time.monotonic()-last[1]<30:continue
                        self.worker.run_once(ident)
                        observed[ident]=(self._delivery_wake(ident),time.monotonic())
                    else:self.worker.run_once(ident)
            except Exception:
                # Readback/status remains available; unresolved rows block
                # dispatch. A transient exception is never proof of absence.
                stop.wait(1)


def original_manual_recovery(host,store,db,action,attempt_record):
    """Admit only the stock recovery of the one unresolved original attempt.

    Called under host.lock. The stock controller still owns its full
    recovery/readback, phase, writer, and quiescence checks. This is not a
    general phase launch or a new CHECK permission.
    """
    from .release_check_worker import delivery_checked
    base=host.root.parents[1]/'GatewayReleases'
    rows=[]
    for row in db.execute("SELECT a.job,e.context,e.outcome FROM release_actions a "
                          "JOIN release_check_execution e ON e.action_id=a.id "
                          "WHERE a.state='CHECK_SEALED'"):
        outcome=json.loads(row['outcome'])
        history=outcome.get('delivery')
        if not history or len(history['confirmed'])!=4:rows.append((row,outcome,history))
    need(len(rows)==1,'RELEASE_HANDOFF_UNRESOLVED')
    row,outcome,history=rows[0]
    job=exact_job(json.loads(row['job']))
    ctx=context_checked(json.loads(row['context']),job)
    need(host.resolve(job)==ctx and history is not None,'RELEASE_HANDOFF_UNRESOLVED')
    delivery_checked(history,ctx,outcome['receiptDigest'])
    pending=history['pending']
    if 'gate' in history:
        gate=host._phase_gate(job,ctx,history)
        need(gate['state']=='EFFECT_ADMITTED' or
             (gate['schemaVersion']==2 and gate['state']=='AUTHORIZED_BEFORE_EFFECT'),
             'RELEASE_HANDOFF_ORIGINAL_RECOVERY_REQUIRED')
    need((pending=='Apply' and action in ('Apply','Return') and attempt_record)
         or (pending in ('Backup','Promote') and action==pending and not attempt_record),
         'RELEASE_HANDOFF_ORIGINAL_RECOVERY_REQUIRED')
    pointer=strict(read(base/('attempt.json' if pending=='Apply' else 'current.json')))
    path=Path(pointer['record'])
    need(path.is_absolute() and path.name=='record.json' and path.parent.parent==base
         and len(path.parent.name)==32 and all(c in '0123456789abcdef' for c in path.parent.name)
         and (not attempt_record or Path(attempt_record)==path),'RELEASE_HANDOFF_ORIGINAL_RECOVERY_REQUIRED')
    raw=read(path);record=strict(raw);go=record['bootstrapOwnerGo']
    manifest=host.entry(job)['manifest']
    need(record['schema']=='fortis-extension-release-v1' and 'ordinaryHandover' in record
         and record['source']['hash'].lower()==ctx['sourceRecordDigest']
         and go['sourceRecordDigest']==ctx['sourceRecordDigest']
         and go['attemptId']==ctx['attemptId'] and go['intentDigest']==ctx['intentDigest']
         and go['checkDigest']==outcome['receiptDigest']
         and record['runtime']['runId']==path.parent.name
         and record['runtime']['image']=='sha256:'+manifest['artifacts']['gateway']
         and record['runtime']['registryReleaseNonce']==ctx['targetNonce'],
         'RELEASE_HANDOFF_ORIGINAL_RECOVERY_REQUIRED')
    if pending!='Apply':
        need(record['phase']=='Complete' and record['activated'] is True
             and hashlib.sha256(raw).hexdigest()==history['confirmed'][1]['recordDigest'],
             'RELEASE_HANDOFF_ORIGINAL_RECOVERY_REQUIRED')
        anchor=strict(read(base/'maintenance-publication-v3.json'))
        rec=anchor['record']
        phases=('BACKUP_FROZEN',) if pending=='Backup' else ('PROMOTE_FROZEN','COMPLETION_PENDING','NORMAL')
        # Pending publication is also stock-owned, but only of the same
        # original transition. A mere unchanged predecessor is not recovery.
        nxt=anchor.get('next',{})
        need(anchor['schema']=='fortis-successor-maintenance-publication-v2'
             and anchor['state'] in ('Committed','Pending')
             and anchor['sourceRecordHash'].lower() in (ctx['sourceRecordDigest'],
                                                        history['confirmed'][1]['recordDigest'])
             and rec.get('attempt',{}).get('attemptId')==ctx['attemptId']
             and (rec['phase'] in phases or (anchor['state']=='Pending'
                 and nxt.get('phase') in phases and nxt.get('attempt')==rec['attempt'])),
             'RELEASE_HANDOFF_ORIGINAL_RECOVERY_REQUIRED')


def manual_admission(action=None,attempt_record=None,*,verify_controller=True):
    """Only invoked by the stock controller while it owns host.lock.
    Read-only verification; no creation, migration, or state transition.
    """
    root=host_root()
    profile=strict(read(root/'profile.json'))
    host=ProtectedHost(root,profile['shellReceiptDb'],manual=True,verify_controller=verify_controller)
    store=ReleaseHandoffStore(root/'release.sqlite',key=host.key,admission=host.admission,
                 boundary=host.boundary,ledger_pin=host.release_pin,inspect_only=True)
    host.store=store
    host.inventory()
    need(host._resource_candidate() is None and host._preparation_candidate() is None,
         'RELEASE_PREPARATION_ORIGINAL_UNRESOLVED')
    with store.db(readonly=True) as db:
        db.execute('BEGIN')
        need(store.ledger_complete(db) and not db.execute(
            "SELECT 1 FROM release_actions WHERE state NOT IN ('STOP_BEFORE_EFFECT','CHECK_SEALED') LIMIT 1").fetchone(),
            'RELEASE_HANDOFF_UNRESOLVED')
        if store.delivery_unresolved(db):
            original_manual_recovery(host,store,db,action,attempt_record)
    with host.legacy_ledger.connect() as db:
        need(legacy_quiescent(db),'RELEASE_LEGACY_UNRESOLVED')
    if host.shell_observation is not None:need(host.shell_observation.conflict(refresh=False) is None,'RELEASE_SHELL_EFFECT_UNRESOLVED')
    print('FORTIS_RELEASE_MANUAL_ADMISSION_PASS')

def maintenance_admission():
    """Read-only stock maintenance admission while host.lock is held.

    Like manual_admission, but does not require the evolving source
    controller to match the release-profile controller pin or private ACL.
    All profile/ledger/preparation/delivery/legacy/shell guards remain.
    """
    manual_admission(verify_controller=False)

if __name__=='__main__':
    import sys
    args=sys.argv[1:]
    need(args and args[0] in ('--manual-admission','--maintenance-admission') and len(args) in (1,2,3),ERROR)
    if args[0]=='--maintenance-admission':
        need(len(args)==1,ERROR)
        maintenance_admission()
    else:
        manual_admission(*args[1:])
