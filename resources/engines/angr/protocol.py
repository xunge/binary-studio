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
