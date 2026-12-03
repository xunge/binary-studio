"""Strict JSONL protocol primitives; addresses never cross JSON as numbers."""
import re

SCHEMA_VERSION = 1
MAX_REQUEST_BYTES = 1024 * 1024
DEFAULT_RESPONSE_BYTES = 8 * 1024 * 1024


class WorkerError(Exception):
    def __init__(self, code, message, status='failed'):
        super().__init__(message)
        self.code, self.status = code, status


def address(value):
    if not isinstance(value, str) or not re.fullmatch(r'0x[0-9a-fA-F]{1,16}', value):
        raise WorkerError('InvalidParams', 'Address must be a hexadecimal unsigned 64-bit string')
    return int(value, 16)


def hx(value):
    if not isinstance(value, int) or value < 0 or value >= 2**64:
        raise WorkerError('InvalidAddress', 'Analysis produced an address outside unsigned 64-bit space')
    return hex(value)


def validate_request(value):
    if not isinstance(value, dict) or set(value) != {'schemaVersion','requestId','sessionId','operation','params'}:
        raise WorkerError('InvalidRequest', 'Request must contain exactly the protocol envelope fields')
    if type(value['schemaVersion']) is not int or value['schemaVersion'] != SCHEMA_VERSION:
        raise WorkerError('ProtocolVersion', 'Only schemaVersion 1 is supported')
    for key in ('requestId', 'sessionId', 'operation'):
        if not isinstance(value[key], str) or not value[key] or len(value[key]) > 128 or any(ord(c) < 32 for c in value[key]):
            raise WorkerError('InvalidRequest', f'Invalid {key}')
    if not isinstance(value['params'], dict):
        raise WorkerError('InvalidRequest', 'params must be an object')
    return value


def response(request, data=None, warnings=None, error=None, status='success'):
    return {'schemaVersion':1,'requestId':request.get('requestId') if isinstance(request.get('requestId'),str) else '',
            'sessionId':request.get('sessionId') if isinstance(request.get('sessionId'),str) else '',
            'status':status,'data':data,'warnings':warnings or [],'error':error}

_envelope = validate_request
OPS = {'probe','open','analyze','metadata','disassembly','cfg','callgraph','refs','decompile','ir','irPage','linear','stats','close','invalidate'}
BOOT = {'installDirectory','javaHome','jvmMemoryLimit','maxResponseBytes'}
QUERY = {'address','addressSpace','count'}

def validate_request(value):
    _envelope(value)
    op,p=value['operation'],value['params']
    if op not in OPS: raise WorkerError('UnsupportedOperation','Unsupported operation')
    allowed=BOOT if op=='probe' else BOOT|{'path','projectDirectory','analysisOptions'} if op=='open' else QUERY|({'timeoutSeconds'} if op in {'decompile','ir','irPage'} else set())|({'stage','offset','limit','detailOffset','detailLimit'} if op in {'ir','irPage'} else set()) if op in {'disassembly','cfg','callgraph','refs','decompile','ir','irPage','linear','invalidate'} else set()
    if set(p)-allowed: raise WorkerError('InvalidParams','Unknown parameters: '+', '.join(sorted(set(p)-allowed)))
    for key in {'installDirectory','javaHome','path','projectDirectory','addressSpace'} & p.keys():
        if not isinstance(p[key],str) or not p[key] or '\0' in p[key] or len(p[key])>4096: raise WorkerError('InvalidParams','Invalid '+key)
    if op in {'disassembly','cfg','callgraph','refs','decompile','ir','irPage','linear','invalidate'}:
        address(p.get('address'))
    for key,minimum,maximum in [('detailOffset',0,1000000000),('detailLimit',1,32768),('offset',0,1000000000),('limit',1,500),('jvmMemoryLimit',256,32768),('count',1,10000),('timeoutSeconds',1,1800),('maxResponseBytes',65536,33554432)]:
        if key in p and (type(p[key]) is not int or not minimum<=p[key]<=maximum): raise WorkerError('InvalidParams','Invalid '+key)
    if op=='open' and 'path' not in p: raise WorkerError('InvalidParams','path required')
    if 'analysisOptions' in p:
        opts=p['analysisOptions']
        if not isinstance(opts,dict) or len(opts)>256 or any(not isinstance(k,str) or len(k)>256 or type(v) not in (bool,str) or isinstance(v,str) and len(v)>4096 for k,v in opts.items()): raise WorkerError('InvalidParams','Invalid analysisOptions')
    if 'stage' in p and p['stage'] not in ('instruction','high'): raise WorkerError('InvalidParams','Invalid IR stage')
    return value
