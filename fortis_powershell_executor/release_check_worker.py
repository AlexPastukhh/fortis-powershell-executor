"""Independent bounded ordinary CHECK worker.

The stock adapter is supplied by a trusted local composition. In particular
the adapter must call permit(context, stage) under the *stock controller
lock* and the owning effect exclusion at each write, with the durable
worker mapping already recorded. The adapter may not treat a prior permit
as a blanket authorization. A local
fixture can implement the host observations; no arbitrary commands, default
Windows launch or Apply/Backup/Promote exist here.
"""
import json
from .release_handoff import ReleaseHandoffStore, ReleaseDenied, need, digest, canonical, matches, UUID, HEX, SHA, binding, verify_proof
from .release_effect_boundary import HostEffectBoundary

CONTEXT_FIELDS={'sourceRunId','sourceRecordDigest','targetNonce','attemptId','intentDigest','pairDigest','manifestDigest'}
OUTCOME_FIELDS={'state','attemptId','intentDigest','pairDigest','receiptDigest'}
TERMINAL={'STOP_BEFORE_EFFECT','CHECK_SEALED'}

DELIVERY_PHASES=('CHECK_SEALED','STAGED_TARGET_FROZEN','BACKUP_FROZEN','NORMAL')
DELIVERY_ACTIONS=('Apply','Backup','Promote')


def unused_absence_checked(proof,context):
    need(type(proof) is dict and set(proof)=={'result','intentDigest','exactPredecessor',
             'revoked','expired','receipts','checkpoint','holdSnapshot'}
         and proof['result']=='PROTECTED_PAIR_BEGIN_NOT_APPLIED'
         and proof['intentDigest']==context['intentDigest']
         and type(proof['exactPredecessor']) is bool and proof['revoked'] is True
         and proof['expired'] is True and proof['receipts'] is None,
         'RELEASE_RECOVERY_ABSENCE_UNCONFIRMED')
    # Historical exact-predecessor fixture DTOs predate the drift contract.
    # Require complete current checkpoint/hold witness on the new branch.
    if not proof['exactPredecessor']:
        cp=proof['checkpoint'];holds=proof['holdSnapshot']
        need(type(cp) is dict and set(cp)=={'sourceRevision','sourceCursor','snapshotRevision','eventDigest','profileDigest'}
             and all(type(cp[k]) is int and cp[k]>=0 for k in ('sourceRevision','snapshotRevision'))
             and cp['snapshotRevision']>=cp['sourceRevision']>0
             and type(cp['sourceCursor']) is str and len(cp['sourceCursor'])==40 and all(c in '0123456789abcdef' for c in cp['sourceCursor']) and matches(HEX,cp['eventDigest']) and matches(HEX,cp['profileDigest'])
             and type(holds) is dict and set(holds)=={'instanceId','scopeDigest','snapshotRevision','eventDigest','holds'}
             and matches(UUID,holds['instanceId']) and matches(HEX,holds['scopeDigest'])
             and holds['snapshotRevision']==cp['snapshotRevision'] and holds['eventDigest']==cp['eventDigest']
             and holds['holds']==[], 'RELEASE_RECOVERY_ABSENCE_UNCONFIRMED')
    return proof


def delivery_checked(value,context,check_digest):
    """Continuation of the original stock attempt, not a second job."""
    need(type(value) is dict and set(value) in ({'confirmed','pending'},{'confirmed','pending','declined'},
                          {'confirmed','pending','gate'},{'confirmed','pending','unused'},
                          {'confirmed','pending','returned'})
         and type(value['confirmed']) is list and 1<=len(value['confirmed'])<=4,
         'RELEASE_DELIVERY_HISTORY_CHANGED')
    rows=value['confirmed']
    for index,row in enumerate(rows):
        need(type(row) is dict and set(row)=={'phase','attemptId','checkDigest','recordDigest','backupDigest','completion'}
             and row['phase']==DELIVERY_PHASES[index] and row['attemptId']==context['attemptId']
             and row['checkDigest']==check_digest and matches(HEX,row['recordDigest']),
             'RELEASE_DELIVERY_HISTORY_CHANGED')
        if index==0:
            need(row['recordDigest']==check_digest,'RELEASE_DELIVERY_HISTORY_CHANGED')
        if index>=2:
            need(matches(HEX,row['backupDigest']) and row['recordDigest']==rows[1]['recordDigest'],
                 'RELEASE_DELIVERY_HISTORY_CHANGED')
        else:need(row['backupDigest'] is None,'RELEASE_DELIVERY_HISTORY_CHANGED')
        if index==3:
            c=row['completion']
            need(type(c) is dict and set(c)=={'pending','evidence','readback','normal'}
                 and row['backupDigest']==rows[2]['backupDigest']
                 and c['pending']['phase']=='COMPLETION_PENDING'
                 and c['pending']['attempt']['attemptId']==context['attemptId']
                 and c['pending']['proofDigest']==digest(c['evidence'])
                 and c['normal']['phase']=='NORMAL'
                 and c['normal']['attempt']==c['pending']['attempt']
                 and c['normal']['previousDigest']==digest(c['pending'])
                 and c['normal']['proofDigest']==digest(c['readback'])
                 and c['readback']['attemptId']==context['attemptId']
                 and c['readback']['pairDigest']==context['pairDigest']
                 and c['readback']['holdSnapshot']['holds']==[],
                 'RELEASE_DELIVERY_HISTORY_CHANGED')
            for role in ('gateway','registry'):
                proof=c['evidence']['controllers'][role]
                need(proof['applyRecordDigest']==row['recordDigest']
                     and proof['backupRecordDigest']==row['backupDigest'],
                     'RELEASE_DELIVERY_HISTORY_CHANGED')
        else:need(row['completion'] is None,'RELEASE_DELIVERY_HISTORY_CHANGED')
    pending=value['pending']
    need(pending is None or (len(rows)<4 and pending==DELIVERY_ACTIONS[len(rows)-1]),
         'RELEASE_DELIVERY_HISTORY_CHANGED')
    if 'returned' in value:
        r=value['returned']
        need(pending is None and len(rows)==1 and type(r) is dict
             and set(r)=={'phase','attemptId','checkDigest','recordDigest','publication','holdSnapshot','checkpoint'}
             and r['phase']=='RETURNED_RECOVERY_HOLD' and r['attemptId']==context['attemptId']
             and r['checkDigest']==check_digest and matches(HEX,r['recordDigest']),
             'RELEASE_DELIVERY_HISTORY_CHANGED')
        pub=r['publication'];record=pub['record'];holds=r['holdSnapshot']
        need(pub['schema']=='fortis-successor-maintenance-publication-v2' and pub['state']=='Committed'
             and pub['sourceRecordHash'].lower()==context['sourceRecordDigest']
             and pub['digest']==digest(record) and pub['registryDigest']==digest(holds)
             and pub['previousRegistryDigest']==pub['registryDigest']
             and record['phase']=='RECOVERY_HOLD' and record['attempt']['attemptId']==context['attemptId']
             and record['generation']==record['attempt']['sourceGeneration']
             and record['previousDigest']==digest(pub['previous'])
             and pub['previous']['attempt']==record['attempt']
             and pub['previous']['phase'] in ('CHECK_SEALED','APPLY_STOP','STAGED_TARGET_FROZEN')
             and len(holds['holds'])==2 and all(h['stateFreeze'] is True
                 and h['pairDigest']==context['pairDigest'] and h['pairId']==context['attemptId']
                 for h in holds['holds'])
             and r['checkpoint']['snapshotRevision']==holds['snapshotRevision']
             and r['checkpoint']['eventDigest']==holds['eventDigest'],
             'RELEASE_DELIVERY_HISTORY_CHANGED')
    if 'gate' in value:
        need(pending is not None and matches(UUID,value['gate']),
             'RELEASE_DELIVERY_HISTORY_CHANGED')
    if 'unused' in value:
        need(pending is None and len(rows)<4 and value['unused']=={
            'state':'UNUSED_BEFORE_EFFECT','action':DELIVERY_ACTIONS[len(rows)-1],
            'predecessor':rows[-1]},'RELEASE_DELIVERY_HISTORY_CHANGED')
    if 'declined' in value:
        need(pending is None and len(rows)<4 and value['declined']=={
            'state':'DECLINED_BEFORE_EFFECT','action':DELIVERY_ACTIONS[len(rows)-1],
            'predecessor':rows[-1]},'RELEASE_DELIVERY_HISTORY_CHANGED')
    return value


def delivery_summary(value):
    rows=value['confirmed'];last=rows[-1]
    result={'phase':last['phase'],'attemptId':last['attemptId'],
            'pending':value['pending'],'recordDigest':last['recordDigest'],
            'completionDigest':digest(last['completion']['readback']) if last['completion'] else None}
    if 'declined' in value:result['declined']=value['declined']['action']
    if 'unused' in value:result['unused']=value['unused']['action']
    if 'returned' in value:
        r=value['returned']
        result.update(phase=r['phase'],recordDigest=r['recordDigest'],
                      holdDigest=r['publication']['registryDigest'],installed=False)
    return result



def context_checked(value,job):
    need(type(value) is dict and set(value)==CONTEXT_FIELDS
         and type(value['sourceRunId']) is str and len(value['sourceRunId'])==32
         and all(c in '0123456789abcdef' for c in value['sourceRunId'])
         and matches(UUID,value['targetNonce']) and matches(UUID,value['attemptId'])
         and all(matches(HEX,value[k]) for k in ('sourceRecordDigest','intentDigest','pairDigest','manifestDigest'))
         and value['manifestDigest']==job['manifestDigest'],'RELEASE_CONTEXT_BINDING_INVALID')
    return json.loads(canonical(value))


class ReleaseCheckWorker:
    def __init__(self,store,controller):
        need(type(store) is ReleaseHandoffStore and type(store.boundary) is HostEffectBoundary
             and all(callable(getattr(controller,k,None)) for k in ('resolve','invoke','readback')),
             'RELEASE_WORKER_CONFIG')
        self.store,self.controller=store,controller

    def _row(self,ident):
        with self.store.db() as d:
            r=self.store.row(d,ident)
            return dict(r) if r else None

    def _move(self,ident,before,after,*,reason=None,binding=None):
        with self.store.db() as d:
            d.execute('BEGIN IMMEDIATE')
            return d.execute('UPDATE release_actions SET state=?,stop_reason=? WHERE id=? AND state=? '
                             'AND (? IS NULL OR binding=?)',
                             (after,reason,ident,before,binding,binding)).rowcount==1

    def _context(self,ident):
        with self.store.db() as d:
            r=d.execute('SELECT context,context_digest FROM release_check_execution WHERE action_id=?',(ident,)).fetchone()
        need(r is not None,'RELEASE_CONTEXT_UNKNOWN')
        value=json.loads(r['context'])
        need(digest(value)==r['context_digest'],'RELEASE_CONTEXT_CHANGED')
        return value

    def _check_predecessor(self,job,context):
        with self.store.db() as d:
            row=self.store.row(d,job['actionId'])
            need(row is not None and row['digest']==digest(job),'RELEASE_STATE_CHANGED')
            link=self.store.replacement_for(d,row)
            if link is None:return
            old=self.store.row(d,link['priorActionId']) or self.store.history(d,link['priorActionId'])
            previous,_=self.store.protected_stop(d,old)
            drift='retirementDigest' in link
            need(context['attemptId']!=previous['attemptId']
                 and context['intentDigest']!=previous['intentDigest']
                 and all(context[k]==previous[k] for k in ('sourceRunId','sourceRecordDigest'))
                 and (context['targetNonce']!=previous['targetNonce'] if drift else context['targetNonce']==previous['targetNonce']),
                 'RELEASE_FRESH_ATTEMPT_REQUIRED')
        # Trusted stock adapter must reconcile the exact archived proof
        # with both manifests/intents before any new controller launch.
        validate=getattr(self.controller,'validate_replacement',None)
        need(callable(validate) and validate(job,context,link) is True,
             'RELEASE_REPLACEMENT_EVIDENCE_CHANGED')

    def _fresh(self,job,claims,stage):
        durable=getattr(self.controller,'durable_preparation',lambda j:False)
        if not claims['issuedAt']<=int(self.store.clock())<claims['expiresAt']:
            if stage not in ('claim','before-launch') or durable(job) is not True:
                return False
        if self.store.boundary.release_allowed() is not True:
            return False
        with self.store.admission(job,claims,stage) as allowed:
            return allowed is True

    def _observe(self,ident,job,context):
        # Protected readback may establish an original CHECK_SEALED even if
        # invocation ACK was lost. Absence of a record is never no-effect.
        result=self.controller.readback(job,context)
        if result is None:return None
        need(type(result) is dict and set(result)==OUTCOME_FIELDS
             and result['state'] in ('BEGIN_RECEIPTS_VERIFIED','CHECK_SEALED')
             and all(result[k]==context[k] for k in ('attemptId','intentDigest','pairDigest'))
             and matches(HEX,result['receiptDigest']),'RELEASE_READBACK_CHANGED')
        saved=result
        if result['state']=='CHECK_SEALED' and callable(getattr(self.controller,'delivery_evidence',None)):
            # Commit the verified seal receipt and first delivery row together.
            first=dict(phase='CHECK_SEALED',attemptId=context['attemptId'],
                       checkDigest=result['receiptDigest'],recordDigest=result['receiptDigest'],
                       backupDigest=None,completion=None)
            saved={**result,'delivery':{'confirmed':[first],'pending':None}}
            delivery_checked(saved['delivery'],context,result['receiptDigest'])
        with self.store.db() as d:
            d.execute('BEGIN IMMEDIATE')
            row=self.store.row(d,ident)
            need(row['state'] in ('DISPATCHED','RECOVERY_REQUIRED'),'RELEASE_STATE_CHANGED')
            d.execute('UPDATE release_check_execution SET outcome=? WHERE action_id=?',
                      (canonical(saved).decode(),ident))
            if result['state']=='CHECK_SEALED':
                d.execute("UPDATE release_actions SET state='CHECK_SEALED' WHERE id=?",(ident,))
            elif row['state']=='RECOVERY_REQUIRED':
                d.execute("UPDATE release_actions SET state='DISPATCHED' WHERE id=?",(ident,))
        return result

    def _delivery_outcome(self,ident):
        with self.store.db(readonly=True) as d:
            row=self.store.row(d,ident)
            need(row is not None and row['state']=='CHECK_SEALED','RELEASE_DELIVERY_NOT_SEALED')
            return json.loads(d.execute('SELECT outcome FROM release_check_execution WHERE action_id=?',
                                       (ident,)).fetchone()[0])

    def _save_delivery(self,ident,original,value,context):
        delivery_checked(value,context,original['receiptDigest'])
        updated={**original,'delivery':value}
        with self.store.db() as d:
            d.execute('BEGIN IMMEDIATE')
            need(self.store.row(d,ident)['state']=='CHECK_SEALED'
                 and d.execute('UPDATE release_check_execution SET outcome=? WHERE action_id=? AND outcome=?',
                     (canonical(updated).decode(),ident,canonical(original).decode())).rowcount==1,
                 'RELEASE_DELIVERY_HISTORY_CHANGED')
        return updated

    def _continue_delivery(self,ident,job,context,lifetime,*,readback_only=False):
        """One inherited lease, exact stock phases and independent local GO.

        No renewed CHECK authorization. After a possibly dispatched phase,
        only its positive protected successor readback can settle it.
        Restart never automatically launches an unresolved phase.
        """
        observe=getattr(self.controller,'delivery_evidence',None)
        advance=getattr(self.controller,'advance_delivery',None)
        if not callable(observe) or not callable(advance):return
        original=self._delivery_outcome(ident)
        need(original['state']=='CHECK_SEALED','RELEASE_DELIVERY_NOT_SEALED')
        history=original.get('delivery')
        if history is None:
            current=observe(job,context,lifetime=lifetime)
            need(current is not None and current['phase']=='CHECK_SEALED','RELEASE_DELIVERY_UNKNOWN')
            history={'confirmed':[current],'pending':None}
            original=self._save_delivery(ident,original,history,context)
        while True:
            history=delivery_checked(original['delivery'],context,original['receiptDigest'])
            if len(history['confirmed'])==4 or 'returned' in history:return
            need(self.store.boundary.ledger_complete()
                 and self.store.boundary.no_unresolved_shell(),'RELEASE_DELIVERY_DENIED')
            current=observe(job,context,lifetime=lifetime)
            if current is None:return
            if current['phase']=='RETURNED_RECOVERY_HOLD':
                # Return is terminal for this delivery, NOT for the
                # retained Registry hold or the global exclusion.
                need(history['pending']=='Apply' and len(history['confirmed'])==1,
                     'RELEASE_DELIVERY_HISTORY_CHANGED')
                self._save_delivery(ident,original,{'confirmed':history['confirmed'],
                    'pending':None,'returned':current},context)
                return
            if history['pending'] is not None:
                # A durable dispatch intent is never reclaimed. Only exact
                # positive successor evidence can advance after lost ACK.
                if current['phase']!=DELIVERY_PHASES[len(history['confirmed'])]:
                    # Only a retained phase gate written BEFORE dispatch and
                    # checked by stock BEFORE effects can prove unused/declined.
                    # Legacy pending or a missing/changed gate stays UNKNOWN.
                    settle=getattr(self.controller,'unused_delivery',None)
                    if current==history['confirmed'][-1] and 'gate' in history and callable(settle):
                        proof=settle(job,context,history,lifetime=lifetime)
                        if proof in ('UNUSED_BEFORE_EFFECT','DECLINED_BEFORE_EFFECT'):
                            key='unused' if proof=='UNUSED_BEFORE_EFFECT' else 'declined'
                            self._save_delivery(ident,original,{'confirmed':history['confirmed'],
                                'pending':None,key:{'state':proof,'action':history['pending'],
                                                   'predecessor':current}},context)
                    return
                settled={'confirmed':history['confirmed']+[current],'pending':None}
                original=self._save_delivery(ident,original,settled,context)
                continue
            need(current==history['confirmed'][-1],'RELEASE_DELIVERY_HISTORY_CHANGED')
            if readback_only:return
            action=DELIVERY_ACTIONS[len(history['confirmed'])-1]
            pending={'confirmed':history['confirmed'],'pending':action}
            reserve=getattr(self.controller,'reserve_delivery',None)
            if callable(reserve):
                pending['gate']=reserve(job,context,action,current,lifetime=lifetime)
            original=self._save_delivery(ident,original,pending,context)
            # Stock controller independently reads the original predecessor
            # and obtains the exact phase-local owner confirmation.
            try:
                decision=advance(job,context,action,lifetime=lifetime)
                if decision=={'state':'DECLINED_BEFORE_EFFECT','action':action,
                              'predecessor':current}:
                    # A returned stock refusal plus unchanged fresh readback,
                    # under the original lease. Lost refusal ACK stays pending.
                    if observe(job,context,lifetime=lifetime)==current:
                        self._save_delivery(ident,original,{'confirmed':history['confirmed'],
                                                           'pending':None,'declined':decision},context)
                    return
            except Exception:pass
            # Even a successful process return is not a receipt. Re-read.
            # On predecessor or unconfirmed outcome leave pending intact.

    def _recovery_claims(self,ident,job):
        with self.store.db() as d:
            row=d.execute('SELECT claims,binding,proof FROM release_recoveries WHERE action_id=? ORDER BY rowid DESC LIMIT 1',
                          (ident,)).fetchone()
        if row is None:return None
        c=verify_proof(job,json.loads(row['proof']),self.store.key,stage='recover',now=int(self.store.clock()))
        need(c==json.loads(row['claims']) and binding(c)==row['binding'],'RELEASE_RECOVERY_CHANGED')
        return c

    def _recover_fresh(self,job,c,stage):
        if (not c['issuedAt']<=int(self.store.clock())<c['expiresAt']
                or c['jobDigest']!=digest(job) or not self.store.boundary.ledger_complete()
                or not self.store.boundary.no_unresolved_shell()
                or self.store.boundary.normal() is not True):
            return False
        with self.store.admission(job,c,stage) as allowed:
            return allowed is True

    def _recover(self,ident,row,job,lifetime):
        """Under the inherited child exclusion; never invoke a new CHECK."""
        c=self._recovery_claims(ident,job)
        if c is None or not callable(getattr(self.controller,'recover_unused',None)):return
        need(c['owner']==row['owner'] and c['actor']==row['actor']
             and c['approvalId']==json.loads(row['claims'])['approvalId'],'RELEASE_RECOVERY_CHANGED')
        if not self._recover_fresh(job,c,'recover-worker'):return
        # A missing Executor row has already been fenced transactionally.
        # Resolve only the original manifest/attempt, not current Desired.
        if row['state']=='RECOVERY_REQUIRED':
            context=context_checked(self.controller.resolve(job),job)
            self._check_predecessor(job,context)
            with self.store.db() as d:
                d.execute('BEGIN IMMEDIATE')
                prior=d.execute('SELECT context,context_digest FROM release_check_execution WHERE action_id=?',(ident,)).fetchone()
                if prior is None:
                    d.execute('INSERT INTO release_check_execution VALUES (?,?,?,NULL)',
                              (ident,canonical(context).decode(),digest(context)))
                else:
                    need(json.loads(prior['context'])==context and prior['context_digest']==digest(context),
                         'RELEASE_CONTEXT_CHANGED')
        else:
            context=context_checked(self._context(ident),job)
        original=self._observe(ident,job,context)
        if original is not None:return
        def permit(observed):
            return context_checked(observed,job)==context and self._recover_fresh(job,c,'recover-effect')
        archive=self.controller.recover_unused(job,context,permit,lifetime=lifetime)
        if archive is None:return
        need(type(archive) is dict and set(archive)=={'context','absence'},
             'RELEASE_RECOVERY_ARCHIVE_CHANGED')
        proof=archive['absence'];saved=archive['context']
        if saved is not None:
            need(type(saved) is dict and saved['schema']=='fortis-successor-maintenance-check-v2'
                 and saved['intentDigest']==context['intentDigest']
                 and digest(saved['intent'])==context['intentDigest']
                 and saved['pairDigest']==context['pairDigest']
                 and saved['sourceRecordHash'].lower()==context['sourceRecordDigest']
                 and saved['targetNonce']==context['targetNonce'] and saved['targetSourceSha']==job['sourceSha']
                 and saved['intent']['authorization']['attemptId']==context['attemptId']
                 and all(saved[k] is None for k in ('begin','registryDigest','draining','payload')),
                 'RELEASE_RECOVERY_ARCHIVE_CHANGED')
        # Only the actual stock protected peer response after revocation
        # and exact predecessor/hold readback can settle absence. A missing
        # file, a timeout or a missing receipt on its own is insufficient.
        unused_absence_checked(proof,context)
        if not proof['exactPredecessor']:
            validate=getattr(self.controller,'validate_drift_absence',None)
            need(callable(validate) and validate(job,proof) is True,'RELEASE_RECOVERY_ABSENCE_UNCONFIRMED')
        outcome={'state':'STOP_BEFORE_EFFECT','attemptId':context['attemptId'],
                 'intentDigest':context['intentDigest'],'pairDigest':context['pairDigest'],
                 'receiptDigest':digest(proof),'archiveDigest':digest(archive),'absence':proof}
        with self.store.db() as d:
            d.execute('BEGIN IMMEDIATE')
            current=self.store.row(d,ident)
            need(current['state'] in ('RECOVERY_REQUIRED','DISPATCHED')
                 and current['binding']==row['binding'],'RELEASE_STATE_CHANGED')
            d.execute('UPDATE release_check_execution SET outcome=? WHERE action_id=?',
                      (canonical(outcome).decode(),ident))
            d.execute("UPDATE release_actions SET state='STOP_BEFORE_EFFECT',stop_reason='PROTECTED_UNUSED' WHERE id=?",(ident,))

    def continue_original(self,ident):
        """Explicit trusted local recovery only, never automatic/HTTP retry.

        Fresh protected original begin readback is mandatory; the stock
        recovery adapter must acquire the stock lock and obtain its exact
        owner-local confirmation. It may never project or begin again.
        """
        need((ident=='current' or matches(UUID,ident)) and callable(getattr(self.controller,'resume',None)),
             'RELEASE_RESUME_NOT_CONFIGURED')
        with self.store.boundary.hold() as lifetime:
            if ident=='current':
                # Select only the unique unfinished durable original; no
                # manually copied IDs or fresh caller-selected candidate.
                with self.store.db(readonly=True) as db:
                    need(self.store.ledger_complete(db),'RELEASE_RESUME_DENIED')
                    candidates=[]
                    for action,state,raw in db.execute(
                            "SELECT a.id,a.state,e.outcome FROM release_actions a LEFT JOIN "
                            "release_check_execution e ON e.action_id=a.id WHERE a.state IN ('DISPATCHED','CHECK_SEALED')"):
                        history=json.loads(raw).get('delivery',{}) if raw else {}
                        if state=='DISPATCHED' or (len(history.get('confirmed',[]))!=4 and 'returned' not in history):
                            candidates.append(action)
                    need(len(candidates)==1,'RELEASE_RESUME_ORIGINAL_UNCONFIRMED')
                    ident=candidates[0]
            row=self._row(ident)
            need(row is not None and row['state'] in ('DISPATCHED','CHECK_SEALED')
                 and self.store.boundary.ledger_complete()
                 and self.store.boundary.no_unresolved_shell(),'RELEASE_RESUME_DENIED')
            job=json.loads(row['job']);context=self._context(ident)
            if row['state']=='CHECK_SEALED':
                self._continue_delivery(ident,job,context,lifetime);return
            original=self._observe(ident,job,context)
            if original and original['state']=='CHECK_SEALED':
                self._continue_delivery(ident,job,context,lifetime);return
            need(original is not None and original['state']=='BEGIN_RECEIPTS_VERIFIED',
                 'RELEASE_RESUME_ORIGINAL_UNCONFIRMED')
            try:self.controller.resume(job,context,lifetime=lifetime)
            except Exception:return
            original=self._observe(ident,job,context)
            if original and original['state']=='CHECK_SEALED':
                self._continue_delivery(ident,job,context,lifetime)

    def run_once(self,ident,*,before_launch=None,after_dispatch=None):
        """One consumer iteration, never called in an HTTP request.

        Optional test-only fault callback runs in CLAIMED, before any possible
        controller invocation. Recovering CLAIMED while holding the same
        exclusive lock is positive proof no launch was admitted by this worker.
        """
        need(matches(UUID,ident))
        with self.store.boundary.hold() as lifetime:
            row=self._row(ident)
            if row is None:return
            job=json.loads(row['job']);claims=json.loads(row['claims'])
            state=row['state']
            if state=='CHECK_SEALED':
                # Startup reconciliation is passive, never a new phase GO.
                if not self.store.boundary.ledger_complete():return
                try:self._continue_delivery(ident,job,self._context(ident),lifetime,readback_only=True)
                except Exception:return
                return
            if state in TERMINAL:return
            if not self.store.boundary.ledger_complete():return
            if state=='HELD':
                if int(self.store.clock())>=claims['expiresAt'] and not getattr(
                        self.controller,'durable_preparation',lambda j:False)(job):
                    self._move(ident,'HELD','STOP_BEFORE_EFFECT',reason='APPROVAL_EXPIRED_UNUSED',binding=row['binding'])
                return
            if state=='CLAIMED':
                # Under the actual shared child-lifetime lock, reconcile
                # only a durable CLAIMED row with its original approval.
                # Any journal break keeps the unresolved state.
                with self.store.db() as d:
                    d.execute('BEGIN IMMEDIATE')
                    current=self.store.row(d,ident)
                    if (not self.store.ledger_complete(d) or current['state']!='CLAIMED'
                            or d.execute('SELECT 1 FROM release_check_execution WHERE action_id=?',(ident,)).fetchone()):
                        return
                    d.execute("UPDATE release_actions SET state='STOP_BEFORE_EFFECT',"
                              "stop_reason='WORKER_INTERRUPTED_BEFORE_LAUNCH' WHERE id=?",(ident,))
                return
            if state in ('DISPATCHED','RECOVERY_REQUIRED'):
                try:
                    if state=='DISPATCHED':
                        context=self._context(ident)
                        if self._observe(ident,job,context) is not None:return
                        # Original Pending settlement is safe after restart
                        # only with exact durable mapping and inherited
                        # lifetime exclusion. It never grants new CHECK.
                        settle=getattr(self.controller,'settle_pending',None)
                        if callable(settle):
                            if not self.store.boundary.no_unresolved_shell():return
                            settle(job,context,lifetime=lifetime)
                    self._recover(ident,row,job,lifetime)
                except Exception:return
                return
            need(state=='RELEASED')
            if not self._fresh(job,claims,'claim'):
                self._move(ident,'RELEASED','STOP_BEFORE_EFFECT',reason='ADMISSION_DENIED');return
            if not self._move(ident,'RELEASED','CLAIMED'):return
            if before_launch is not None:before_launch()
            try:
                context=context_checked(self.controller.resolve(job),job)
                self._check_predecessor(job,context)
                if not self._fresh(job,claims,'before-launch'):
                    self._move(ident,'CLAIMED','STOP_BEFORE_EFFECT',reason='PINS_OR_ADMISSION_CHANGED');return
            except Exception:
                # The only operations so far were passive resolution.
                self._move(ident,'CLAIMED','STOP_BEFORE_EFFECT',reason='PINS_OR_ADMISSION_CHANGED');return
            # This is the last safe no-launch state. From here on only
            # protected original readback can settle ambiguity.
            with self.store.db() as d:
                d.execute('BEGIN IMMEDIATE')
                current=self.store.row(d,ident)
                need(self.store.ledger_complete(d) and current['state']=='CLAIMED'
                     and current['binding']==row['binding'],'RELEASE_STATE_CHANGED')
                d.execute('INSERT INTO release_check_execution VALUES (?,?,?,NULL)',
                          (ident,canonical(context).decode(),digest(context)))
                d.execute("UPDATE release_actions SET state='DISPATCHED' WHERE id=?",(ident,))
            if after_dispatch is not None:after_dispatch()
            stages=[]
            denied_before_effect=False
            denied=False
            def permit(observed,stage):
                nonlocal denied_before_effect,denied
                need(not denied and len(stages)<3
                     and stage==('context','projection','begin')[len(stages)],
                     'RELEASE_PERMIT_ORDER')
                # The adapter calls this under the actual stock controller
                # lock: before context write, projection, and begin.
                if (context_checked(observed,job)!=context or
                        not self._fresh(job,claims,'effect-'+stage)):
                    denied_before_effect=not stages
                    denied=True
                    return False
                stages.append(stage)
                return True
            try:
                self.controller.invoke(job,context,permit,lifetime=lifetime)
            except Exception:
                pass # unknown launch/outcome: exact readback only
            if denied_before_effect and not stages:
                # Explicit negative permit while controller is still under
                # the trusted lock, not inference from an absent receipt.
                self._move(ident,'DISPATCHED','STOP_BEFORE_EFFECT',reason='LOCKED_EFFECT_DENIED')
                return
            try:
                original=self._observe(ident,job,context)
                if original and original['state']=='CHECK_SEALED':
                    self._continue_delivery(ident,job,context,lifetime)
            except Exception:return
