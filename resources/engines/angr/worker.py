#!/usr/bin/env python3
"""One persistent, isolated static-analysis session over strict JSON Lines.

FD 1 is redirected to stderr before dependency imports, including native writes.
Only the private duplicated protocol descriptor can write response frames.
"""
import os
import sys

# Perform this before importing angr, CLE, pyvex or any third party package.
_PROTOCOL_FD=os.dup(1)
os.set_inheritable(_PROTOCOL_FD,False)
os.dup2(2,1)
sys.stdout=sys.stderr
_PROTOCOL=os.fdopen(_PROTOCOL_FD,'w',encoding='utf-8',buffering=1)

import hashlib
import json
import logging
import platform
import secrets
import time
import traceback
from collections import OrderedDict
from pathlib import Path
from protocol import WorkerError,MAX_REQUEST_BYTES,DEFAULT_RESPONSE_BYTES,validate_request,response,address,hx
import analysis
import decompiler
import loader
import ir

logging.basicConfig(stream=sys.stderr,level=logging.WARNING)
_START=time.monotonic()


class Session:
    def __init__(self):
        self.session_id=None;self.project=None;self.cfg=None;self.revision=0
        self.cfg_options=analysis.config_options({});self.decompiler_options=decompiler.options({})
        self.decompiled=OrderedDict();self.cursor_key=secrets.token_bytes(32)
        self.max_response_bytes=DEFAULT_RESPONSE_BYTES;self.timings={};self.warnings=[];self.cache_hit=False
        self.versions={};self.path=None;self.digest=None
        self.query_cache=OrderedDict();self.query_cache_bytes=0;self.mapping_supported=None

    def require_project(self):
        if self.project is None: raise WorkerError('SessionNotOpen','Open a binary first')

    def require_cfg(self):
        self.require_project()
        if self.cfg is None: raise WorkerError('AnalysisRequired','Run CFGFast analysis before this query')

    def dispatch(self,request):
        op=request['operation']
        self.warnings=[]
        if self.session_id is not None and request['sessionId']!=self.session_id:
            raise WorkerError('SessionMismatch','This worker belongs to a different session')
        if op!='getProvenance': self.cache_hit=False
        cacheable=op in {'getFunctions','getDisassembly','getBasicBlocks','getControlFlowGraph','getFunctionCallGraph','getStrings','getSymbols','getImports','getExports','getSections','getSegments','getXrefsTo','getXrefsFrom','getLinearDisassembly'}
        key=json.dumps([op,request['params']],sort_keys=True)
        if cacheable and key in self.query_cache:
            self.cache_hit=True
            data,warnings,_=self.query_cache[key]
            self.warnings=list(warnings);self.query_cache.move_to_end(key)
            return data
        data=self._dispatch(request)
        if cacheable:
            size=len(json.dumps(data,ensure_ascii=False).encode())
            if size<=self.max_response_bytes:
                self.query_cache[key]=(data,list(self.warnings),size);self.query_cache_bytes+=size
                while len(self.query_cache)>16 or self.query_cache_bytes>self.max_response_bytes*2:
                    _,(_,_,removed)=self.query_cache.popitem(last=False);self.query_cache_bytes-=removed
        return data

    def _dispatch(self,request):
        op=request['operation'];p=request['params']
        if self.session_id is not None and request['sessionId']!=self.session_id:
            raise WorkerError('SessionMismatch','This worker belongs to a different session')
        if op=='detect':
            from detection import detect
            return detect()
        if op=='open': return self.open(request['sessionId'],p)
        if op=='close':
            self.project=None;self.cfg=None;self.decompiled.clear();self.query_cache.clear();self.query_cache_bytes=0
            return {'closed':True}
        self.require_project()
        if op=='analyze':
            if p.get('mode','fast')!='fast': raise WorkerError('UnsupportedAnalysisMode','Only actual CFGFast fast mode is implemented','unsupported')
            cfg_options=analysis.config_options(p.get('cfgFastOptions',self.cfg_options))
            start=time.monotonic()
            self.cfg=None;self.decompiled.clear();self.query_cache.clear();self.query_cache_bytes=0
            self.revision+=1  # invalidate cursors even if a new analysis fails
            self.cursor_key=secrets.token_bytes(32)
            # Clear both per-worker and angr-owned decompiler caches on reanalysis.
            self.project.kb.decompilations.cached.clear()
            if self.revision>1:
                import angr
                self.project.kb=angr.KnowledgeBase(self.project)
            self.cfg=self.project.analyses.CFGFast(**cfg_options)
            self.cfg_options=cfg_options
            self.timings['cfgFastMs']=(time.monotonic()-start)*1000
            return {'analysisRevision':self.revision,'mode':'fast'}
        if op=='getBinaryInfo': return loader.info(self.project,self.path,self.versions['angr'])
        if op=='getFunctions': return analysis.functions(self)
        if op=='getSections': return loader.sections(self.project)
        if op=='getSegments': return loader.segments(self.project)
        if op=='getProvenance': return self.provenance()
        if op=='getStrings': return self.strings()
        if op in ('getSymbols','getImports','getExports'): return self.symbols(op)
        if op=='getLinearDisassembly':
            a=address(p.get('address'));count=p.get('count',128)
            if type(count) is not int or not 1<=count<=500: raise WorkerError('InvalidParams','Linear disassembly count must be 1..500')
            raw=a & ~1 if self.project.arch.name.startswith('ARM') else a
            if self.project.loader.find_object_containing(raw) is not self.project.loader.main_object: raise WorkerError('UnmappedAddress','Address is outside the main object')
            b=self.project.factory.block(a,num_inst=count)
            return [analysis.instruction(b,i,self.project) for i in b.capstone.insns]
        if op=='getIRDetail': return ir.detail(self,p)
        if op=='getIRPage': return ir.page(self,p)
        a=address(p.get('address'))
        if op=='getDisassembly': return analysis.disassembly(self,a)
        if op=='getControlFlowGraph': return analysis.graph(self,a)
        if op=='getBasicBlocks': return analysis.graph(self,a)['blocks']
        if op=='getFunctionCallGraph': return analysis.call_graph(self,a)
        if op=='decompileFunction': return decompiler.result(self,a)
        if op in ('getXrefsTo','getXrefsFrom'):
            self.require_cfg()
            self.warnings.append('Partial: only CFGFast-confirmed Knowledge Base data references; absence is not proof of no reference')
            refs=self.project.kb.xrefs.get_xrefs_by_dst(a) if op=='getXrefsTo' else self.project.kb.xrefs.get_xrefs_by_ins_addr(a)
            return [{'from':hx(x.ins_addr),'to':hx(x.dst),'type':str(x.type),'fromSpace':'ram','toSpace':'ram','certainty':'confirmed'} for x in refs if x.ins_addr is not None and x.dst is not None]
        raise WorkerError('UnsupportedCapability',f'Unknown operation: {op}','unsupported')

    def open(self,session_id,p):
        # Validate before replacing a live session.
        cfg=analysis.config_options(p.get('cfgFastOptions',{}))
        dec=decompiler.options(p.get('decompilerOptions',{}))
        config=p.get('config',{})
        if not isinstance(config,dict): raise WorkerError('InvalidConfiguration','config must be an object')
        max_bytes=p.get('maxResponseBytes',config.get('maxResponseBytes',DEFAULT_RESPONSE_BYTES))
        memory=p.get('maxWorkerMemory',config.get('maxWorkerMemory',2048))
        if type(max_bytes) is not int or not 65536<=max_bytes<=33554432 or type(memory) is not int or not 256<=memory<=16384:
            raise WorkerError('InvalidConfiguration','Invalid worker response or memory budget')
        path=p.get('path')
        if not isinstance(path,str) or not path or '\0' in path: raise WorkerError('InvalidParams','path must be a nonempty file path')
        path=Path(path).resolve()
        if not path.is_file(): raise WorkerError('FileNotFound','Binary file does not exist')
        if sys.platform.startswith('linux'):
            import resource
            # Only tighten soft/hard limits; parent enforces RSS on macOS.
            old_soft,old_hard=resource.getrlimit(resource.RLIMIT_AS)
            target=memory*1024*1024
            resource.setrlimit(resource.RLIMIT_AS,(min(target,old_soft) if old_soft>0 else target,min(target,old_hard) if old_hard>0 else target))
        start=time.monotonic()
        import angr
        from detection import dependencies
        versions,_=dependencies()
        startup_ms=(time.monotonic()-start)*1000
        load_start=time.monotonic()
        project=angr.Project(str(path),auto_load_libs=False)
        if type(project.loader.main_object).__name__=='Blob': raise WorkerError('UnsupportedFormat','Blob fallback is forbidden','unsupported')
        self.project=project;self.path=path;self.session_id=session_id;self.cfg=None;self.revision=0
        self.cfg_options=cfg;self.decompiler_options=dec;self.decompiled.clear();self.versions=versions
        self.query_cache.clear();self.query_cache_bytes=0;self.mapping_supported=None
        self.cursor_key=secrets.token_bytes(32);self.max_response_bytes=max_bytes
        self.timings={'workerStartupMs':startup_ms,'fileLoadMs':(time.monotonic()-load_start)*1000}
        digest=hashlib.sha256()
        with path.open('rb') as binary:
            for block in iter(lambda:binary.read(1024*1024),b''): digest.update(block)
        self.digest=digest.hexdigest()
        return loader.info(project,path,versions['angr'])

    def symbols(self,op):
        obj=self.project.loader.main_object
        if op=='getImports':
            return [{'name':name,'addressSpace':'ram','type':'import',**({'plt':hx(obj.plt[name])} if name in getattr(obj,'plt',{}) else {})} for name in obj.imports]
        symbols=[s for s in obj.symbols if s.name and (op!='getExports' or s.is_export)]
        return [{'name':s.name,'address':hx(s.rebased_addr),'addressSpace':'extern' if s.is_import else 'ram','size':str(s.size),'type':str(s.type)} for s in symbols]

    def strings(self):
        self.require_cfg()
        self.warnings.append('Partial: only actual CFGFast-recovered string memory_data; no raw-file candidate scan')
        result=[]
        for a,data in self.cfg.model.memory_data.items():
            if str(data.sort) not in ('string','unicode') or not data.content: continue
            content=data.content
            text=content.decode('utf-16-le' if data.sort=='unicode' else 'utf-8',errors='replace') if isinstance(content,bytes) else str(content)
            result.append({'address':hx(a),'size':data.size,'length':len(text),'string':text,'type':'cfg-recovered-'+str(data.sort)})
        return result

    def provenance(self):
        cfg_hash=hashlib.sha256(json.dumps({'cfgFastOptions':self.cfg_options,'decompilerOptions':self.decompiler_options},sort_keys=True).encode()).hexdigest()
        info=loader.info(self.project,self.path,self.versions['angr'])
        return {'binarySha256':self.digest,'engineId':'angr','engineVersion':self.versions['angr'],
                'decompilerId':'angr-decompiler','decompilerVersion':self.versions['angr'],'decompilerVersionKnown':True,
                'sessionId':self.session_id,'analysisRevision':self.revision,'analysisConfigHash':cfg_hash,
                'elapsedMs':sum(self.timings.get(key,0) for key in ('workerStartupMs','fileLoadMs','cfgFastMs','decompileMs')),'cacheHit':self.cache_hit,'completeness':'partial',
                'warnings':['Only CFGFast fast analysis is implemented']+(['AddressMappingUnsupported'] if self.mapping_supported is False else []),
                'timings':self.timings,'fileSize':info['size'],'binaryFormat':info['format'],'binaryType':loader.binary_type(self.project.loader.main_object),
                'architecture':self.project.arch.name,'addressSpace':'ram','analysisMode':'fast',
                'pythonVersion':platform.python_version(),'versions':self.versions,'cfgFastOptions':self.cfg_options,'decompilerOptions':self.decompiler_options,
                'irStages':{'vex':'vex-lifted','ail':'clinic-cc-graph'},'decompilerCacheEntries':len(self.decompiled),'queryCacheEntries':len(self.query_cache),'queryCacheBytes':self.query_cache_bytes}


def main():
    session=Session()
    while True:
        raw=sys.stdin.buffer.readline(MAX_REQUEST_BYTES+1)
        if not raw: break
        req={}
        close=False
        try:
            if len(raw)>MAX_REQUEST_BYTES:
                raise WorkerError('RequestTooLarge','Request exceeds 1 MiB maximum frame size')
            if not raw.endswith(b'\n'): raise WorkerError('InvalidFrame','Request must end with a newline')
            try: req=json.loads(raw,parse_constant=lambda x: (_ for _ in ()).throw(ValueError('Non-finite JSON number')))
            except (ValueError,UnicodeDecodeError) as exc: raise WorkerError('InvalidJSON',str(exc)) from exc
            validate_request(req)
            start=time.monotonic()
            data=session.dispatch(req)
            session.timings[req['operation']+'Ms']=(time.monotonic()-start)*1000
            result=response(req,data,session.warnings,status='partial' if session.warnings else 'success')
            close=req['operation']=='close'
        except WorkerError as exc:
            result=response(req if isinstance(req,dict) else {},error={'code':exc.code,'message':str(exc)},status=exc.status)
        except Exception as exc:
            traceback.print_exc(file=sys.stderr)
            # CLE unsupported architecture/format exceptions retain the actual reason.
            code='UnsupportedFormat' if type(exc).__name__ in ('CLECompatibilityError','ArchNotFound') else 'AnalysisFailed'
            result=response(req if isinstance(req,dict) else {},error={'code':code,'message':f'{type(exc).__name__}: {exc}'[:4096]},status='unsupported' if code=='UnsupportedFormat' else 'failed')
        encoded=json.dumps(result,ensure_ascii=False,separators=(',',':'),allow_nan=False)
        if len(encoded.encode('utf-8'))+1>session.max_response_bytes:
            result=response(req,error={'code':'ResponseTooLarge','message':'Response exceeded configured maxResponseBytes; use bounded IR paging or a smaller query'},status='failed')
            encoded=json.dumps(result,separators=(',',':'))
        _PROTOCOL.write(encoded+'\n');_PROTOCOL.flush()
        if close or len(raw)>MAX_REQUEST_BYTES: break


if __name__=='__main__': main()
