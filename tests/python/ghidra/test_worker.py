"""Resident PyGhidra protocol tests and opt-in real JVM smoke (no target execution)."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]
ENGINE = ROOT / 'resources/engines/ghidra'
spec = importlib.util.spec_from_file_location('ghidra_protocol', ENGINE / 'protocol.py')
p = importlib.util.module_from_spec(spec) if spec else None
if spec and spec.loader and spec.origin and Path(spec.origin).exists(): spec.loader.exec_module(p)

class ProtocolTests(unittest.TestCase):
    def test_worker_protocol_exists(self):
        self.assertTrue(hasattr(p, 'validate_request'), 'Resident strict protocol not implemented')

    def test_validation(self):
        if not hasattr(p, 'validate_request'): self.fail('Resident strict protocol not implemented')
        r = dict(schemaVersion=1,requestId='r',sessionId='s',operation='ir',params={'address':'0xffffffffffffffff','stage':'instruction'})
        self.assertEqual(p.validate_request(r), r)
        for params in ({'address':123},{'address':'0x10000000000000000'}, {'address':'0x1','stage':'fake'}, {'address':'0x1','count':True}, {'address':'0x1','arbitrary':True}):
            with self.assertRaises(p.WorkerError): p.validate_request(dict(r,params=params))
        self.assertEqual(p.address('0xffffffffffffffff'),2**64-1)

class FramingTests(unittest.TestCase):
    def exchange(self,frames):
        proc=subprocess.run([sys.executable,'-u',str(ENGINE/'worker.py')],input=frames,capture_output=True,timeout=15)
        self.assertEqual(proc.returncode,0,proc.stderr.decode())
        return [json.loads(line) for line in proc.stdout.splitlines()]
    def test_invalid_json_and_duplicates_are_json_only(self):
        packets=self.exchange(b'not json\n{"schemaVersion":1,"schemaVersion":1}\n')
        self.assertEqual(len(packets),2)
        self.assertTrue(all(x['status']=='failed' for x in packets))
        self.assertEqual(packets[1]['error']['code'],'InvalidRequest')
    def test_oversized_frame_stops_without_parsing_fragments(self):
        packets=self.exchange(b'x'*(1024*1024+5)+b'\n')
        self.assertEqual(len(packets),1)
        self.assertEqual(packets[0]['error']['code'],'RequestLimit')
    def test_cross_session_access_is_rejected(self):
        req=lambda sid: json.dumps(dict(schemaVersion=1,requestId='r',sessionId=sid,operation='stats',params={})).encode()+b'\n'
        packets=self.exchange(req('one')+req('two'))
        self.assertEqual(packets[0]['status'],'success')
        self.assertEqual(packets[1]['error']['code'],'SessionMismatch')
    def test_no_import_on_bad_params(self):
        req=dict(schemaVersion=1,requestId='r',sessionId='s',operation='open',params={'path':'/nonexistent','maxResponseBytes':True})
        packets=self.exchange(json.dumps(req).encode()+b'\n')
        self.assertEqual(packets[0]['error']['code'],'InvalidParams')

class QueryRegressionTests(unittest.TestCase):
    def run_query_check(self,code):
        result=subprocess.run([sys.executable,'-c',"import sys;sys.path.insert(0,"+repr(str(ENGINE))+");"+code],capture_output=True,timeout=15)
        self.assertEqual(result.returncode,0,result.stderr.decode())
    def test_function_disassembly_never_silently_truncates(self):
        self.run_query_check("""
import worker
from types import SimpleNamespace
s=worker.Session()
s.program=SimpleNamespace(getListing=lambda:SimpleNamespace(getInstructions=lambda body,direction:iter(range(10001))))
worker.analysis.function=lambda program,p:SimpleNamespace(getBody=lambda:None)
worker.analysis.instruction=lambda i:{'address':hex(i)}
rows=s.query('disassembly',{'address':'0x1'})
assert len(rows)==10001, 'full function was silently truncated'
try: s.query('disassembly',{'address':'0x1','count':10000})
except worker.WorkerError as exc: assert exc.code=='ResultLimit'
else: raise AssertionError('bounded function silently succeeded after dropping rows')
""")
    def test_failed_high_query_preserves_real_low_export(self):
        self.run_query_check("""
import worker
s=worker.Session();s.program=object()
worker.analysis.function=lambda program,p:object()
low={'language':'pcode','instructions':[{'address':'0x1','text':'actual low'}],'pcode':[{'opcode':'COPY'}],'high':[]}
worker.ir.export=lambda program,f:dict(low)
def failed(*args,**kwargs): raise worker.WorkerError('DecompileFailed','native timeout')
from types import SimpleNamespace
s.decompiler=SimpleNamespace(get=failed);s.monitor=lambda:None
result=s.query('ir',{'address':'0x1','stage':'high'})
assert result['pcode']==low['pcode']
assert result['high']==[] and result['highError']=='native timeout'
""")

@unittest.skipUnless(os.getenv('BINARY_STUDIO_TEST_PYGHIDRA') == '1','set BINARY_STUDIO_TEST_PYGHIDRA=1 with installed PyGhidra')
class RealWorkerTests(unittest.TestCase):
    def test_real_lazy_queries_reuse_and_clean_shutdown(self):
        fixture_spec=importlib.util.spec_from_file_location('angr_fixture',ROOT/'resources/engines/angr/fixture.py')
        fixture=importlib.util.module_from_spec(fixture_spec);fixture_spec.loader.exec_module(fixture)
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryFile() as err:
            binary=Path(tmp)/'sample.elf';binary.write_bytes(fixture.elf_fixture())
            proc=subprocess.Popen([sys.executable,'-u',str(ENGINE/'worker.py')],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=err,text=True)
            counter=0
            def request(op,**params):
                nonlocal counter
                counter+=1
                proc.stdin.write(json.dumps(dict(schemaVersion=1,requestId=str(counter),sessionId='real',operation=op,params=params))+'\n');proc.stdin.flush()
                packet=json.loads(proc.stdout.readline())
                self.assertEqual(set(packet),{'schemaVersion','requestId','sessionId','status','data','warnings','error'})
                self.assertEqual(packet['status'],'success',packet)
                return packet['data']
            try:
                settings={'installDirectory':os.getenv('GHIDRA_INSTALL_DIR','/opt/homebrew/opt/ghidra/libexec'),'javaHome':os.getenv('JAVA_HOME','/opt/homebrew/opt/openjdk@25/libexec/openjdk.jdk/Contents/Home'),'jvmMemoryLimit':1024}
                self.assertTrue(request('probe',**settings)['result']['nativeDecompilerVerified'])
                request('open',path=str(binary),projectDirectory=tmp,analysisOptions={'Decompiler Parameter ID':False},**settings)
                request('analyze')
                meta=request('metadata')['result'];self.assertTrue(meta['functions'])
                address=meta['functions'][0]['address']
                for op,extra in [('disassembly',{}),('cfg',{}),('callgraph',{}),('refs',{}),('linear',{'count':5}),('ir',{'stage':'instruction'})]:
                    data=request(op,address=address,**extra);self.assertEqual(data['metrics']['decompileCalls'],0)
                code_query=request('decompile',address=address);dec=code_query['result'];self.assertIn('code',dec)
                self.assertEqual(code_query['metrics'].get('highExports'),0,'C-only must not serialize High P-code')
                self.assertTrue(all(ann['end']>=ann['start'] and ann['coordinateEncoding']=='utf16' for ann in dec['annotations']))
                high=request('ir',address=address,stage='high');self.assertTrue(high['result']['high'])
                self.assertEqual(high['metrics']['decompileCalls'],1)
                self.assertEqual(high['metrics']['highExports'],1)
                cached=request('decompile',address=address);self.assertEqual(cached['result'],dec)
                self.assertEqual(cached['metrics']['jvmStarts'],1)
                self.assertEqual(cached['metrics']['imports'],1)
                request('invalidate',address=address)
                uncached=request('decompile',address=address)
                self.assertEqual(uncached['metrics']['decompilations'],2)
                self.assertEqual(uncached['metrics']['jvmStarts'],1)
                self.assertEqual(uncached['result'],dec)
                request('close');proc.stdin.close();self.assertEqual(proc.wait(timeout=20),0)
                self.assertFalse(list(Path(tmp).glob('binary-studio-*')))
            finally:
                if proc.poll() is None: proc.kill();proc.wait()
                proc.stdout.close()
                if not proc.stdin.closed: proc.stdin.close()
