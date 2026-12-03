#!/usr/bin/env python3
"""Resident, static-only PyGhidra session. Original stdout is protocol-only."""
import os
import sys
_PROTOCOL_FD=os.dup(1)
os.set_inheritable(_PROTOCOL_FD,False)
os.dup2(2,1)
sys.stdout=sys.stderr
_PROTOCOL=os.fdopen(_PROTOCOL_FD,'w',encoding='utf-8',buffering=1)

import json
import signal
import tempfile
import time
import traceback
from pathlib import Path
from collections import OrderedDict
from protocol import WorkerError,MAX_REQUEST_BYTES,DEFAULT_RESPONSE_BYTES,validate_request,response
import analysis
import decompiler
import ir

class Session:
    def __init__(self):
        self.session_id=None;self.boot=None;self.project=None;self.program=None;self.consumer=None;self.temp=None;self.decompiler=None;self.path=None;self.options={};self.revision=0
        self.cache=OrderedDict();self.cache_bytes=0;self.max_response_bytes=DEFAULT_RESPONSE_BYTES
        self.metrics=dict(jvmStarts=0,imports=0,analyses=0,analysisRuns=0,decompilations=0,decompileCalls=0,programOpens=0,decompilerOpens=0,queries=0,cacheHits=0,revision=0)
    def start(self,p):
        self.max_response_bytes=p.get('maxResponseBytes',self.max_response_bytes)
        config=(p.get('installDirectory'),p.get('javaHome'),p.get('jvmMemoryLimit',1024))
        if self.boot is not None:
            if any(k in p and config[i]!=self.boot[i] for i,k in enumerate(('installDirectory','javaHome','jvmMemoryLimit'))): raise WorkerError('ConfigurationMismatch','JVM configuration cannot change within a worker')
            return
        for name in ('installDirectory','javaHome'):
            if name in p and not Path(p[name]).is_dir(): raise WorkerError('InvalidParams',name+' must be an existing directory')
        if 'javaHome' in p:
            os.environ['JAVA_HOME']=p['javaHome'];os.environ['JAVA_HOME_OVERRIDE']=p['javaHome']
        from pyghidra.launcher import HeadlessPyGhidraLauncher
        start=time.monotonic();launcher=HeadlessPyGhidraLauncher(install_dir=Path(config[0]) if config[0] else None)
        launcher.vm_args=[arg for arg in launcher.vm_args if not arg.startswith(('-Xmx','-Dcpu.core.limit=','-Dcpu.core.override=','-XX:ParallelGCThreads=','-XX:CICompilerCount='))]+[f'-Xmx{config[2]}m','-Dcpu.core.limit=2','-XX:ParallelGCThreads=2','-XX:CICompilerCount=2']
        launcher.start();self.boot=config;self.metrics['jvmStarts']+=1;self.metrics['startupMs']=(time.monotonic()-start)*1000
        from ghidra.util import SystemUtilities
        self.metrics['analysisThreadPoolSize']=int(SystemUtilities.getDefaultThreadPoolSize())
    def monitor(self):
        from ghidra.util.task import TaskMonitor
        return TaskMonitor.DUMMY
    def probe(self,p):
        self.start(p)
        import jpype
        from ghidra.program.util import DefaultLanguageService
        from ghidra.program.model.lang import LanguageID
        from ghidra.program.database import ProgramDB
        from ghidra.program.flatapi import FlatProgramAPI
        from ghidra.app.decompiler import DecompInterface
        from java.lang import Object,System
        from java.io import ByteArrayInputStream
        consumer=Object();lang=DefaultLanguageService.getLanguageService().getLanguage(LanguageID('x86:LE:64:default'))
        program=ProgramDB('BinaryStudioNativeProbe',lang,lang.getDefaultCompilerSpec(),consumer);di=DecompInterface();tx=program.startTransaction('native static probe')
        self.metrics['probeProgramOpens']=self.metrics.get('probeProgramOpens',0)+1
        try:
            addr=program.getAddressFactory().getDefaultAddressSpace().getAddress(0x1000)
            program.getMemory().createInitializedBlock('probe',addr,ByteArrayInputStream(jpype.JArray(jpype.JByte)([-61])),1,self.monitor(),False)
            api=FlatProgramAPI(program,self.monitor());api.disassemble(addr);fn=api.createFunction(addr,'binary_studio_probe')
            if not di.openProgram(program): raise WorkerError('NativeDecompilerUnavailable',str(di.getLastMessage()))
            self.metrics['probeDecompilerOpens']=self.metrics.get('probeDecompilerOpens',0)+1
            self.metrics['probeDecompilations']=self.metrics.get('probeDecompilations',0)+1
            result=di.decompileFunction(fn,10,self.monitor())
            if not result.decompileCompleted() or result.getDecompiledFunction() is None: raise WorkerError('NativeDecompilerUnavailable',str(result.getErrorMessage()))
        finally:
            di.dispose();program.endTransaction(tx,False);program.release(consumer)
        languages=[]
        for desc in DefaultLanguageService.getLanguageService().getLanguageDescriptions(False):
            languages.append(dict(id=str(desc.getLanguageID()),processor=str(desc.getProcessor()),compilers=[str(c.getCompilerSpecID()) for c in desc.getCompatibleCompilerSpecDescriptions()]))
        return dict(nativeDecompilerVerified=True,languages=languages,javaVersion=str(System.getProperty('java.version')),javaHome=str(System.getProperty('java.home')),pythonVersion=sys.version.split()[0])
    def open(self,p):
        if self.program is not None: raise WorkerError('SessionAlreadyOpen','Close the current Program before opening another')
        path=Path(p['path']).expanduser().resolve()
        if not path.is_file(): raise WorkerError('FileNotFound','Input must be an existing regular file')
        self.start(p)
        import pyghidra
        from java.lang import Object
        parent=Path(p.get('projectDirectory',tempfile.gettempdir())).expanduser().resolve()
        if not parent.is_dir(): raise WorkerError('InvalidParams','projectDirectory must exist')
        self.temp=tempfile.TemporaryDirectory(prefix='binary-studio-',dir=parent)
        try:
            start=time.monotonic();self.project=pyghidra.open_project(self.temp.name,'resident',create=True)
            self.consumer=Object()
            loaded=pyghidra.program_loader().source(str(path)).project(self.project).load()
            try: self.program=loaded.getPrimaryDomainObject(self.consumer)
            finally: loaded.close()
            self.metrics['imports']+=1;self.metrics['programOpens']+=1;self.metrics['importMs']=(time.monotonic()-start)*1000
            self.path=str(path);self.options=p.get('analysisOptions',{})
            self.configure()
            self.decompiler=decompiler.Decompiler(self.program,self.metrics)
            return {'opened':True}
        except BaseException:
            self.close();raise
    def configure(self):
        from ghidra.app.plugin.core.analysis import AutoAnalysisManager
        from ghidra.program.model.listing import Program
        tx=self.program.startTransaction('Binary Studio analysis options')
        ok=False
        try:
            AutoAnalysisManager.getAnalysisManager(self.program).initializeOptions()
            opts=self.program.getOptions(Program.ANALYSIS_PROPERTIES)
            for name,value in self.options.items():
                if not opts.getOptionNames().contains(name): raise WorkerError('InvalidAnalysisOption','Unknown Ghidra analysis option: '+name)
                option_type=str(opts.getType(name))
                if type(value) is bool and option_type=='BOOLEAN_TYPE': opts.setBoolean(name,value)
                elif type(value) is str and option_type=='STRING_TYPE': opts.setString(name,value)
                else: raise WorkerError('InvalidAnalysisOption','Type mismatch for '+name)
            ok=True
        finally: self.program.endTransaction(tx,ok)
    def close(self):
        self.cache.clear();self.cache_bytes=0
        try:
            if self.decompiler is not None: self.decompiler.close()
        finally:
            self.decompiler=None
            try:
                if self.program is not None: self.program.release(self.consumer)
            finally:
                self.program=None;self.consumer=None
                try:
                    if self.project is not None: self.project.close()
                finally:
                    self.project=None
                    if self.temp is not None: self.temp.cleanup();self.temp=None
        return {'closed':True}
    def dispatch(self,r):
        op=r['operation'];p=r['params'];start=time.monotonic()
        if self.session_id is not None and r['sessionId']!=self.session_id: raise WorkerError('SessionMismatch','Worker belongs to another session')
        if self.session_id is None: self.session_id=r['sessionId']
        self.metrics['queries']+=1
        key=json.dumps([self.revision,op,p],sort_keys=True)
        cacheable=op in {'metadata','disassembly','cfg','callgraph','refs','linear','ir','decompile'}
        if cacheable and key in self.cache:
            self.metrics['cacheHits']+=1;self.cache.move_to_end(key);result=self.cache[key][0]
        else:
            result=self.query(op,p)
            if cacheable:
                size=len(json.dumps(result,ensure_ascii=False).encode())
                if size<=self.max_response_bytes:
                    self.cache[key]=(result,size);self.cache_bytes+=size
                    while len(self.cache)>32 or self.cache_bytes>16*1024*1024:
                        _,(_,removed)=self.cache.popitem(last=False);self.cache_bytes-=removed
        self.metrics['revision']=self.revision;self.metrics['lastQueryMs']=(time.monotonic()-start)*1000;self.metrics[op+'Ms']=self.metrics['lastQueryMs']
        return {'result':result,'metrics':dict(self.metrics)}
    def query(self,op,p):
        if op=='probe': return self.probe(p)
        if op=='open': return self.open(p)
        if op=='stats': return dict(self.metrics)
        if op=='close': return self.close()
        if self.program is None: raise WorkerError('SessionNotOpen','Open a binary first')
        if op=='analyze':
            import pyghidra
            self.cache.clear();self.cache_bytes=0;self.revision+=1;self.decompiler.clear()
            start=time.monotonic();pyghidra.analyze(self.program)
            self.metrics['analyses']+=1;self.metrics['analysisRuns']+=1;self.metrics['analysisMs']=(time.monotonic()-start)*1000
            return {'analyzed':True,'revision':self.revision}
        if op=='invalidate':
            addr=analysis.resolve(self.program,p)
            # Native cache is global to the interface; release all serialized results
            # as well so the next query genuinely recomputes its native result.
            self.cache.clear();self.cache_bytes=0;self.decompiler.clear()
            self.metrics['invalidations']=self.metrics.get('invalidations',0)+1
            return {'invalidated':True,'address':analysis.a(addr)}
        if op=='metadata': return analysis.metadata(self.program,self.path)
        if op=='refs': return analysis.refs(self.program,analysis.resolve(self.program,p))
        if op=='linear':
            rows=[]
            for inst in self.program.getListing().getInstructions(analysis.resolve(self.program,p),True):
                rows.append(analysis.instruction(inst))
                if len(rows)>=p.get('count',100): break
            return rows
        f=analysis.function(self.program,p)
        if op=='disassembly':
            # A function result is complete or explicitly rejected. Returning an
            # unmarked prefix would silently differ from the Headless backend.
            return analysis.instructions(self.program,f.getBody(),p.get('count',analysis.MAX_ITEMS))
        if op=='cfg': return analysis.cfg(self.program,f,self.monitor())
        if op=='callgraph': return analysis.callgraph(self.program,f,self.monitor())
        if op=='decompile': return self.decompiler.get(f,self.revision,p.get('timeoutSeconds',30),self.monitor())
        if op=='irPage':
            high=None
            if p.get('stage')=='high':
                high=self.decompiler.get(f,self.revision,p.get('timeoutSeconds',30),self.monitor(),stage='native').getHighFunction()
                if high is None: raise WorkerError('HighUnavailable','No native HighFunction')
            return ir.page(self.program,f,p.get('offset',0),p.get('limit',250),high,p.get('detailOffset'),p.get('detailLimit',32768))
        if op=='ir':
            result=ir.export(self.program,f)
            if p.get('stage','instruction')=='high':
                try:
                    result['high']=self.decompiler.get(f,self.revision,p.get('timeoutSeconds',30),self.monitor(),stage='high')
                except Exception as exc:
                    # Keep successful low IR even when real native high analysis
                    # or its bounded serializer fails. Never fabricate high IR.
                    result['highError']=str(exc)
            return result
        raise WorkerError('UnsupportedOperation','Unsupported operation')

def _terminate(signum,frame): raise SystemExit(128+signum)

def main():
    session=Session();signal.signal(signal.SIGTERM,_terminate);signal.signal(signal.SIGINT,_terminate)
    try:
        while True:
            raw=sys.stdin.buffer.readline(MAX_REQUEST_BYTES+1)
            if not raw: break
            request={}
            try:
                if len(raw)>MAX_REQUEST_BYTES or not raw.endswith(b'\n'): raise WorkerError('RequestLimit','Request exceeds bounded JSONL frame')
                def unique(pairs):
                    out={}
                    for key,val in pairs:
                        if key in out: raise WorkerError('InvalidRequest','Duplicate JSON field')
                        out[key]=val
                    return out
                request=json.loads(raw,object_pairs_hook=unique);validate_request(request)
                packet=response(request,data=session.dispatch(request))
            except WorkerError as exc: packet=response(request if isinstance(request,dict) else {},error={'code':exc.code,'message':str(exc)},status=exc.status)
            except Exception as exc:
                traceback.print_exc(file=sys.stderr);packet=response(request if isinstance(request,dict) else {},error={'code':'WorkerError','message':str(exc)},status='failed')
            encoded=json.dumps(packet,ensure_ascii=False,separators=(',',':'))
            if len(encoded.encode())>session.max_response_bytes:
                packet=response(request,error={'code':'ResponseLimit','message':'Query exceeds configured response budget'},status='failed');encoded=json.dumps(packet,separators=(',',':'))
            _PROTOCOL.write(encoded+'\n');_PROTOCOL.flush()
            if len(raw)>MAX_REQUEST_BYTES or isinstance(request,dict) and request.get('operation')=='close' and packet['status']=='success': break
    finally:
        session.close()
        # JPype shutdown waits for Ghidra executors. The worker owns the whole JVM.
        if session.boot is not None:
            import jpype
            jpype.shutdownJVM()

if __name__=='__main__': main()
