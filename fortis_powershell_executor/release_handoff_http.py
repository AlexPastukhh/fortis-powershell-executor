"""Narrow optional listener routes. No default startup or machine shell grant."""
from dataclasses import dataclass
import hmac
from http import HTTPStatus
import json
import re

from .release_handoff import ReleaseHandoffStore, ReleaseDenied, UUID, NAME, matches

PREFIX='/release-handoff/v1'
RESULT=re.compile(PREFIX+r'/(status|by-release|readiness|evidence|preparation)/([0-9a-f-]{36})\Z')


@dataclass(frozen=True)
class ReleaseHTTPBinding:
    store: ReleaseHandoffStore
    bearer: str
    owner: str
    actor: str
    host: object=None

    def __post_init__(self):
        if (type(self.store) is not ReleaseHandoffStore or type(self.bearer) is not str
                or not 32<=len(self.bearer)<=256 or any(not 33<=ord(c)<=126 for c in self.bearer)
                or type(self.owner) is not str or not 0<len(self.owner)<=128
                or not matches(NAME,self.actor)
                or hmac.compare_digest(self.bearer.encode('ascii'),self.store.key)):
            raise ReleaseDenied('RELEASE_HTTP_CONFIG_INVALID')


def dispatch(handler,method):
    """Return False for all preexisting shell routes. Exact fixed scope only."""
    path=handler.path
    if not path.startswith(PREFIX+'/'):
        return False
    binding=getattr(handler.server,'release_handoff',None)
    if type(binding) is not ReleaseHTTPBinding:
        handler.reply(HTTPStatus.NOT_FOUND,{'error':'ROUTE_NOT_FOUND'})
        return True
    # In addition to listener mTLS, use a distinct release bearer and proof key.
    # An owner-shell or machine-shell bearer must never double as either.
    others=(getattr(handler.server,'secret',None),getattr(handler.server,'machine_bearer',None))
    machine_key=getattr(handler.server,'machine_proof_key',None)
    if (binding.bearer in others or binding.store.key in
            [x.encode('ascii') for x in others if type(x) is str] or
            binding.store.key==machine_key or binding.bearer.encode('ascii')==machine_key):
        handler.reply(HTTPStatus.FORBIDDEN,{'error':'RELEASE_HTTP_CONFIG_INVALID'})
        return True
    if (handler.headers.get('Host')!=handler.server.expected_host or
            not hmac.compare_digest(handler.headers.get('Authorization',''),'Bearer '+binding.bearer)):
        handler.reply(HTTPStatus.UNAUTHORIZED,{'error':'RELEASE_HTTP_AUTH_REQUIRED'})
        return True
    try:
        match=RESULT.fullmatch(path)
        if method=='GET' and match and matches(UUID,match.group(2)):
            if (handler.headers.get('Content-Length') not in (None,'0') or
                    handler.headers.get('Transfer-Encoding')):
                raise ReleaseDenied('RELEASE_HTTP_REQUEST_INVALID')
            kind,ident=match.groups()
            if kind in ('readiness','evidence','preparation'):
                if binding.host is None:raise ReleaseDenied('RELEASE_HOST_NOT_CONFIGURED')
                result=getattr(binding.host,'preparation_status' if kind=='preparation' else kind)(ident)
            else:
                read=binding.store.status if kind=='status' else binding.store.status_release
                result=(binding.host.status_release(ident) if kind=='by-release' and binding.host is not None
                        and callable(getattr(binding.host,'status_release',None)) else
                        read(ident,owner=binding.owner,actor=binding.actor))
                if binding.host is not None and result.get('deliveryOutcome',{}).get('pending'):
                    reason=binding.host.delivery_diagnosis(result)
                    if reason is not None:result['deliveryRecovery']=reason
        elif method=='POST' and path in (PREFIX+'/accept',PREFIX+'/release',PREFIX+'/recover'):
            # No effect-capable release listener may share a generic shell
            # worker that is not under the exact same host exclusion.
            if (binding.store.boundary is None or
                    getattr(getattr(handler.server,'worker',None),'release_boundary',None) is not binding.store.boundary or
                    binding.store.boundary.store is not binding.store or
                    binding.store.boundary.shell is not handler.server.worker):
                raise ReleaseDenied('RELEASE_BOUNDARY_CONFIG')
            if (handler.headers.get('Content-Type')!='application/json' or
                    handler.headers.get('Transfer-Encoding')):
                raise ReleaseDenied('RELEASE_HTTP_REQUEST_INVALID')
            size=int(handler.headers.get('Content-Length','0'))
            if not 0<size<=16384:
                raise ReleaseDenied('RELEASE_HTTP_REQUEST_INVALID')
            raw=handler.rfile.read(size)
            if len(raw)!=size:
                raise ReleaseDenied('RELEASE_HTTP_REQUEST_INVALID')
            def unique(pairs):
                result={}
                for k,v in pairs:
                    if k in result:raise ReleaseDenied('RELEASE_HTTP_REQUEST_INVALID')
                    result[k]=v
                return result
            payload=json.loads(raw,object_pairs_hook=unique)
            if (type(payload) is not dict or set(payload)!={'job','proof'} or
                    payload['job']['actionId']!=handler.headers.get('Idempotency-Key') or
                    payload['proof']['claims']['owner']!=binding.owner or
                    payload['proof']['claims']['actor']!=binding.actor):
                raise ReleaseDenied('RELEASE_HTTP_SCOPE_DENIED')
            op={'accept':binding.store.accept,'release':binding.store.release,
                'recover':binding.store.request_recovery}[path.rsplit('/',1)[1]]
            result=op(payload['job'],payload['proof'])
        else:
            handler.reply(HTTPStatus.NOT_FOUND,{'error':'ROUTE_NOT_FOUND'})
            return True
    except ReleaseDenied as exc:
        handler.reply(HTTPStatus.FORBIDDEN,{'error':str(exc)})
        return True
    except (ValueError,TypeError,KeyError,UnicodeError,RecursionError):
        handler.reply(HTTPStatus.BAD_REQUEST,{'error':'RELEASE_HTTP_REQUEST_INVALID'})
        return True
    except Exception:
        handler.reply(HTTPStatus.INTERNAL_SERVER_ERROR,{'error':'RELEASE_HANDOFF_OUTCOME_UNCONFIRMED'})
        return True
    handler.reply(HTTPStatus.OK,result)
    return True
