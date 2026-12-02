"""Run with BINARY_STUDIO_ANGR_PYTHON or the configured angr venv; targets are never executed."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
ENGINE = ROOT / 'resources/engines/angr'
sys.path.insert(0, str(ENGINE))


class ProtocolTests(unittest.TestCase):
    def test_strict_envelope_and_address(self):
        from protocol import validate_request, WorkerError, address
        r = {'schemaVersion': 1, 'requestId': 'r', 'sessionId': 's', 'operation': 'detect', 'params': {}}
        self.assertEqual(validate_request(r), r)
        for update in [{'schemaVersion': 2}, {'requestId': ''}, {'sessionId': None}, {'params': []}]:
            with self.assertRaises(WorkerError): validate_request(dict(r, **update))
        self.assertEqual(address('0xffffffffffffffff'), 2**64-1)
        for bad in [2**64, '-1', '0x10000000000000000', '42']:
            with self.assertRaises(WorkerError): address(bad)

    def test_fixture_is_real_elf(self):
        from fixture import elf_fixture
        self.assertEqual(elf_fixture()[:4], b'\x7fELF')


class RealWorkerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from fixture import elf_fixture
        cls.temp = tempfile.TemporaryDirectory()
        cls.path = Path(cls.temp.name) / 'controlled.elf'
        cls.path.write_bytes(elf_fixture())

    @classmethod
    def tearDownClass(cls): cls.temp.cleanup()

    def setUp(self):
        self.stderr = tempfile.TemporaryFile()
        self.process = subprocess.Popen([sys.executable, '-u', str(ENGINE/'worker.py')], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.stderr, text=True)
        self.counter = 0

    def tearDown(self):
        self.process.stdin.close()
        self.process.wait(timeout=10)
        self.process.stdout.close()
        self.stderr.close()

    def request(self, operation, **params):
        self.counter += 1
        req = {'schemaVersion': 1, 'requestId': str(self.counter), 'sessionId': 'test', 'operation': operation, 'params': params}
        self.process.stdin.write(json.dumps(req)+'\n'); self.process.stdin.flush()
        response = json.loads(self.process.stdout.readline())
        self.assertEqual(set(response), {'schemaVersion','requestId','sessionId','status','data','warnings','error'})
        self.assertEqual(response['requestId'], req['requestId'])
        return response

    def open_analyze(self):
        info = self.request('open', path=str(self.path))
        self.assertEqual(info['status'], 'success', info)
        self.assertEqual(info['data']['arch'], 'AMD64')
        self.assertEqual(self.request('getFunctions')['error']['code'], 'AnalysisRequired')
        self.assertEqual(self.request('analyze', mode='fast')['status'], 'success')
        functions = self.request('getFunctions')['data']
        self.assertTrue(functions)
        self.assertTrue(all(not f['external'] for f in functions))
        return info['data']['entry']

    def test_real_cfg_decompiler_vex_ail_and_revision(self):
        addr = self.open_analyze()
        instructions = self.request('getDisassembly', address=addr)['data']
        self.assertTrue(any(x['mnemonic']=='ret' for x in instructions))
        cfg = self.request('getControlFlowGraph', address=addr)['data']
        self.assertGreaterEqual(len(cfg['blocks']), 3)
        self.assertTrue(cfg['edges'])
        code = self.request('decompileFunction', address=addr)
        self.assertIn(code['status'], ['success','partial'], code)
        self.assertIn('return', code['data']['code'])
        self.assertTrue(code['data']['annotations'])
        self.assertTrue(all(a['coordinateEncoding']=='utf16' for a in code['data']['annotations']))
        page = self.request('getIRPage', address=addr, language='vex', limit=2)['data']
        self.assertEqual(len(page['statements']), 2)
        self.assertTrue(page['nextCursor'])
        self.assertEqual(self.request('getIRPage', address=addr, language='ail', cursor=page['nextCursor'])['error']['code'],'InvalidCursor')
        self.assertEqual(page['statements'][0]['kind'], 'Ist_IMark')
        self.assertTrue(page['statements'][1]['mapped'])
        more = self.request('getIRPage', address=addr, language='vex', cursor=page['nextCursor'], limit=2)['data']
        self.assertNotEqual(page['statements'][0]['id'],more['statements'][0]['id'])
        ail = self.request('getIRPage', address=addr, language='ail', limit=100)
        self.assertIn(ail['status'], ['success','partial'], ail)
        self.assertTrue(ail['data']['statements'])
        self.assertEqual(ail['data']['stage'], 'clinic-cc-graph')
        self.assertTrue(any(s['details'] for s in ail['data']['statements']))
        branch=next(s for s in ail['data']['statements'] if s['kind']=='ConditionalJump')
        self.assertEqual(branch['details']['condition']['kind'],'BinaryOp')
        self.assertTrue(branch['details']['condition']['operands'])
        self.request('analyze', mode='fast')
        self.assertEqual(self.request('getIRPage', address=addr, language='vex', cursor=page['nextCursor'])['error']['code'], 'InvalidCursor')

    def test_detect_actual_imports_and_analysis(self):
        response = self.request('detect')
        self.assertEqual(response['status'],'success',response)
        self.assertTrue(response['data']['verified']['cfg'])
        self.assertTrue(response['data']['verified']['decompiler'])
        self.assertIn('angr', response['data']['versions'])

    def test_reject_session_mismatch_and_unsafe_options(self):
        self.open_analyze()
        self.assertEqual(self.request('analyze', mode='full')['status'], 'unsupported')
        self.assertEqual(self.request('open', path=str(self.path), cfgFastOptions={'evil':'exec(1)'})['error']['code'], 'InvalidConfiguration')
        self.assertEqual(self.request('getIRPage', address='0x401000',language='vex',limit=501)['error']['code'], 'InvalidParams')
        self.process.stdin.write(json.dumps({'schemaVersion':1,'requestId':'other','sessionId':'other-session','operation':'getFunctions','params':{}})+'\n'); self.process.stdin.flush()
        self.assertEqual(json.loads(self.process.stdout.readline())['error']['code'],'SessionMismatch')

    def test_real_file_mappings(self):
        addr=self.open_analyze()
        segments=self.request('getSegments')['data']
        match=[s for s in segments if int(s['address'],16)<=int(addr,16)<int(s['address'],16)+int(s['fileSize'])]
        self.assertEqual(len(match),1)
        self.assertEqual(int(match[0]['offset'],16)+int(addr,16)-int(match[0]['address'],16),0x1000)
        self.assertEqual(self.request('getProvenance')['data']['binaryType'],'elf-executable')
        self.request('getFunctions')
        self.assertTrue(self.request('getProvenance')['data']['cacheHit'])

class UnicodeMappingTests(unittest.TestCase):
    def test_real_codegen_positions_convert_codepoints_to_utf16(self):
        from decompiler import utf16_offset
        self.assertEqual(utf16_offset('a\U0001f600éZ', 3), 4)
        self.assertEqual(utf16_offset('a\U0001f600éZ', 2), 3)

class FramingTests(unittest.TestCase):
    def run_frames(self, raw, wrapper=None):
        command=[sys.executable,'-u',str(ENGINE/'worker.py')]
        if wrapper: command=[sys.executable,'-u','-c',wrapper,str(ENGINE/'worker.py')]
        process=subprocess.run(command,input=raw,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30)
        return process,[json.loads(line) for line in process.stdout.splitlines()]

    def test_native_and_python_dependency_stdout_stays_off_protocol(self):
        wrapper="""import builtins,os,runpy,sys
original=builtins.__import__
def hooked(name,*a,**kw):
 if name=='angr':
  print('PYTHON DEPENDENCY NOISE')
  os.write(1,b'NATIVE DEPENDENCY NOISE\\n')
 return original(name,*a,**kw)
builtins.__import__=hooked
sys.path.insert(0,os.path.dirname(sys.argv[1]))
runpy.run_path(sys.argv[1],run_name='__main__')
"""
        req={'schemaVersion':1,'requestId':'native','sessionId':'s','operation':'detect','params':{}}
        process,frames=self.run_frames((json.dumps(req)+'\n').encode(),wrapper)
        self.assertEqual(len(frames),1)
        self.assertEqual(frames[0]['status'],'success',frames)
        self.assertIn(b'NATIVE DEPENDENCY NOISE',process.stderr)
        self.assertIn(b'PYTHON DEPENDENCY NOISE',process.stderr)

    def test_bad_json_version_and_coalesced_frames(self):
        req={'schemaVersion':2,'requestId':'bad','sessionId':'s','operation':'detect','params':{}}
        close=dict(req,schemaVersion=1,requestId='close',operation='close')
        process,frames=self.run_frames(b'{bad}\n'+json.dumps(req).encode()+b'\n'+json.dumps(close).encode()+b'\n')
        self.assertEqual(process.returncode,0)
        self.assertEqual([x['error']['code'] if x['error'] else x['status'] for x in frames],['InvalidJSON','ProtocolVersion','success'])
        self.assertEqual(frames[-1]['requestId'],'close')

    def test_oversize_request_is_bounded_and_exits(self):
        process,frames=self.run_frames(b'x'*(1024*1024+1)+b'\n')
        self.assertEqual(frames[0]['error']['code'],'RequestTooLarge')
        self.assertEqual(process.returncode,0)
        self.assertLess(len(process.stdout),1024)

    def test_oversize_response_returns_controlled_error(self):
        wrapper="""import os,runpy,sys
sys.path.insert(0,os.path.dirname(sys.argv[1]))
namespace=runpy.run_path(sys.argv[1],run_name='worker_test')
Session=namespace['Session']
original=Session.__init__
def initialize(self):
 original(self)
 self.max_response_bytes=65536
Session.__init__=initialize
Session.dispatch=lambda self,request:{'large':'x'*70000}
namespace['main']()
"""
        req={'schemaVersion':1,'requestId':'capacity','sessionId':'s','operation':'getFunctions','params':{}}
        process,frames=self.run_frames((json.dumps(req)+'\n').encode(),wrapper)
        self.assertEqual(len(frames),1)
        self.assertEqual(frames[0]['error']['code'],'ResponseTooLarge')
        self.assertLess(len(process.stdout),65536)


class ThumbRangeNormalizationTests(unittest.TestCase):
    def test_mode_identity_kept_and_ranges_use_real_bytes(self):
        # A normalization unit fixture only: this does not establish ARM32 support.
        from types import SimpleNamespace
        from analysis import functions
        main=object()
        blocks=[SimpleNamespace(addr=0x1001,size=4,thumb=True),SimpleNamespace(addr=0x1021,size=2,thumb=True)]
        function=SimpleNamespace(addr=0x1001,name='sub_1001',is_thumb=True,is_simprocedure=False,is_alignment=False,is_plt=False,blocks=blocks)
        project=SimpleNamespace(arch=SimpleNamespace(name='ARMEL',bits=32),
                                loader=SimpleNamespace(main_object=main,find_object_containing=lambda address:main if address==0x1000 else None),
                                kb=SimpleNamespace(functions={0x1001:function}))
        session=SimpleNamespace(project=project,require_cfg=lambda:None)
        result=functions(session)[0]
        self.assertEqual(result['type'],'recovered')
        self.assertEqual(result['address'],'0x1001')
        self.assertEqual(result['byteAddress'],'0x1000')
        self.assertEqual(result['instructionMode'],'thumb')
        self.assertEqual([(r['start'],r['end']) for r in result['ranges']],[('0x1000','0x1004'),('0x1020','0x1022')])
        self.assertEqual([r['blockAddress'] for r in result['ranges']],['0x1001','0x1021'])
        self.assertTrue(all(r['instructionMode']=='thumb' for r in result['ranges']))
        self.assertEqual(result['size'],'6')


class RealThumbDecoderTests(unittest.TestCase):
    def test_controlled_thumb_capstone_keeps_mode_and_exposes_byte_identity(self):
        # Decoder-only controlled shellcode probe, never a product Blob fallback
        # and not a claim that the full ARM32 ELF analysis matrix is verified.
        import angr
        from analysis import instruction,graph
        from types import SimpleNamespace
        project=angr.load_shellcode(bytes.fromhex('01207047'),arch='ARMEL',load_address=0x1000,start_offset=1)
        block=project.factory.block(0x1001)
        self.assertTrue(block.thumb)
        decoded=[instruction(block,ins,project) for ins in block.capstone.insns]
        self.assertEqual([i['address'] for i in decoded],['0x1001','0x1003'])
        self.assertEqual([i['byteAddress'] for i in decoded],['0x1000','0x1002'])
        self.assertTrue(all(i['instructionMode']=='thumb' for i in decoded))
        self.assertEqual([i['bytes'] for i in decoded],['0120','7047'])
        for ins in decoded:
            self.assertEqual(project.loader.memory.load(int(ins['byteAddress'],16),ins['size']).hex(),ins['bytes'])
        project.analyses.CFGFast(normalize=True,function_starts=[0x1001])
        cfg=graph(SimpleNamespace(project=project,require_cfg=lambda:None),0x1001)
        self.assertEqual(cfg['blocks'][0]['address'],'0x1001')
        self.assertEqual(cfg['blocks'][0]['byteAddress'],'0x1000')
        self.assertEqual(cfg['blocks'][0]['instructionMode'],'thumb')
        self.assertEqual(cfg['blocks'][0]['ranges'][0]['start'],'0x1000')
        self.assertEqual(cfg['blocks'][0]['ranges'][0]['end'],'0x1004')


class RealAilPageBudgetTests(unittest.TestCase):
    def test_large_real_ail_first_statement_and_unicode_fit_minimum_frame(self):
        from types import SimpleNamespace
        from unittest.mock import patch
        import angr
        import networkx
        import ir
        from protocol import response
        ailment=angr.ailment
        def tree(depth):
            if not depth: return ailment.Expr.Const(0,0x123456789abcdef0,64)
            return ailment.Expr.BinaryOp(0,'Add',[tree(depth-1),tree(depth-1)],bits=64)
        assignment=ailment.Stmt.Assignment(0,ailment.Expr.Register(0,16,64),tree(10),ins_addr=0x1000)
        label=ailment.Stmt.Label(1,'雪😀'*10000,ins_addr=0x1004)
        last=ailment.Stmt.Return(2,[ailment.Expr.Const(0,42,64)],ins_addr=0x1008)
        block=ailment.Block(0x1000,12,[assignment,label,last])
        graph=networkx.DiGraph();graph.add_node(block)
        session=SimpleNamespace(session_id='😀'*128,revision=1,cursor_key=b'budget-test-key',
                                max_response_bytes=65536,warnings=[])
        original=[str(statement) for statement in block.statements]
        request={'requestId':'😀'*128,'sessionId':session.session_id}
        with patch.object(ir,'get_function',return_value=object()),patch.object(ir,'decompile',return_value=SimpleNamespace(clinic=SimpleNamespace(cc_graph=graph))):
            params={'address':'0x1000','language':'ail','limit':1}
            seen=[]
            while True:
                session.warnings=[]
                result=ir.page(session,params)
                self.assertTrue(result['statements'])
                seen.extend(s['index'] for s in result['statements'])
                envelope=response(request,result,session.warnings,status='partial' if session.warnings else 'success')
                self.assertLessEqual(len(json.dumps(envelope,ensure_ascii=False).encode())+1,session.max_response_bytes)
                if seen[-1]<2:
                    self.assertTrue(result['warnings'])
                    self.assertTrue(session.warnings)
                    self.assertEqual(envelope['status'],'partial')
                    self.assertTrue(result['statements'][0]['details']['truncated'])
                if not result.get('nextCursor'): break
                self.assertNotEqual(params.get('cursor'),result['nextCursor'])
                params['cursor']=result['nextCursor']
            self.assertEqual(seen,[0,1,2])
            # A large requested limit still emits only complete bounded pages.
            graph.remove_node(block)
            graph.add_node(ailment.Block(0x1000,12,[assignment]*20+[label,last]))
            params={'address':'0x1000','language':'ail','limit':500}
            seen=[];pages=0
            while True:
                session.warnings=[]
                result=ir.page(session,params);pages+=1
                self.assertTrue(result['statements'])
                seen.extend(item['index'] for item in result['statements'])
                envelope=response(request,result,session.warnings,status='partial' if session.warnings else 'success')
                self.assertLessEqual(len(json.dumps(envelope,ensure_ascii=False).encode())+1,session.max_response_bytes)
                if not result.get('nextCursor'): break
                self.assertNotEqual(params.get('cursor'),result['nextCursor'])
                params['cursor']=result['nextCursor']
            self.assertGreater(pages,1)
            self.assertEqual(seen,list(range(22)))
        self.assertEqual([str(statement) for statement in block.statements],original)


if __name__ == '__main__': unittest.main()
