"""Real generated format/architecture acceptance; inspect content, never execute targets.

Generate inputs with scripts/generate-samples.sh and generate-cross-samples.sh.
Missing inputs fail rather than silently skipping installed angr integration.
"""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from test_worker import ROOT, ENGINE


class FormatMatrixTests(unittest.TestCase):
    def test_real_format_matrix(self):
        samples=['demo_x86_64.elf','demo_aarch64.elf','demo_x86_64.exe','demo_x86_64.elf.o','demo_aarch64.elf.o']
        samples += [f'demo_{arch}_O{opt}{suffix}' for arch in ['x86_64','arm64'] for opt in range(4) for suffix in ['', '_stripped']]
        results=[]
        for name in samples:
            with self.subTest(sample=name):
                path=ROOT/'tests/samples/generated'/name
                self.assertTrue(path.is_file(),f'Generate real sample first: {path}')
                with tempfile.TemporaryFile() as logs:
                    process=subprocess.Popen([sys.executable,'-u',str(ENGINE/'worker.py')],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=logs,text=True)
                    sequence=0
                    record={'sample':name,'operations':{}}
                    def query(op,**params):
                        nonlocal sequence
                        sequence+=1
                        request={'schemaVersion':1,'requestId':str(sequence),'sessionId':'matrix','operation':op,'params':params}
                        start=time.monotonic()
                        process.stdin.write(json.dumps(request)+'\n');process.stdin.flush()
                        line=process.stdout.readline()
                        self.assertTrue(line,f'Worker exited during {op}')
                        result=json.loads(line)
                        self.assertEqual(result['requestId'],str(sequence))
                        record['operations'][op+(':'+params['language'] if op=='getIRPage' else '')]={'status':result['status'],'elapsedMs':round((time.monotonic()-start)*1000,3),'error':result['error']}
                        return result
                    try:
                        opened=query('open',path=str(path))
                        if opened['status']=='unsupported':
                            self.assertIsNotNone(opened['error'])
                            continue
                        self.assertEqual(opened['status'],'success',opened)
                        record['arch']=opened['data']['arch'];record['format']=opened['data']['format']
                        analyzed=query('analyze',mode='fast')
                        self.assertEqual(analyzed['status'],'success',analyzed)
                        functions=query('getFunctions')['data']
                        self.assertTrue(functions)
                        self.assertTrue(all(not f['external'] for f in functions))
                        record['functionCount']=len(functions)
                        target=next((f for f in functions if f['name'] in ('choose','_factorial','factorial','_add','add')),functions[0])
                        record['function']=target['name'];addr=target['address']
                        dis=query('getDisassembly',address=addr)
                        self.assertTrue(dis['data'],dis)
                        self.assertTrue(all(i['bytes'] and i['mnemonic'] for i in dis['data']))
                        cfg=query('getControlFlowGraph',address=addr)
                        self.assertTrue(cfg['data']['blocks'],cfg)
                        calls=query('getFunctionCallGraph',address=addr)
                        self.assertTrue(calls['data']['nodes'],calls)
                        mapping=query('getSegments')
                        if name.endswith('.o'): self.assertEqual(mapping['status'],'unsupported')
                        else: self.assertTrue(mapping['data'],mapping)
                        vex=query('getIRPage',address=addr,language='vex',limit=30)
                        self.assertTrue(vex['data']['statements'],vex)
                        self.assertTrue(any(s['kind']=='Ist_IMark' for s in vex['data']['statements']))
                        decomp=query('decompileFunction',address=addr)
                        self.assertIn(decomp['status'],('success','partial'),decomp)
                        self.assertTrue(decomp['data']['code'].strip())
                        record['pseudocodeCharacters']=len(decomp['data']['code'])
                        record['annotationCount']=len(decomp['data']['annotations'])
                        ail=query('getIRPage',address=addr,language='ail',limit=30)
                        self.assertIn(ail['status'],('success','partial'),ail)
                        self.assertTrue(ail['data']['statements'],ail)
                        record['ailStatementCount']=len(ail['data']['statements'])
                        provenance=query('getProvenance')['data']
                        self.assertEqual(len(provenance['binarySha256']),64)
                    finally:
                        results.append(record)
                        process.stdin.close();process.wait(timeout=10);process.stdout.close()
        report=Path(tempfile.gettempdir())/'binary-studio-angr-matrix.json'
        report.write_text(json.dumps(results,indent=2))
        print(f'\nActual angr matrix report: {report}',file=sys.stderr)


if __name__=='__main__': unittest.main()
