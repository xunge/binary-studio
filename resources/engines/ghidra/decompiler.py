"""One reusable native DecompInterface and bounded revision-aware result cache."""
from collections import OrderedDict
import json
import time
from analysis import a,space,bounded
from protocol import WorkerError
from ir import pcode

def utf16(text): return len(text.encode('utf-16-le'))//2

def render(f,result):
    from ghidra.app.decompiler import PrettyPrinter,ClangFuncNameToken
    from ghidra.program.model.pcode import PcodeOp
    parts=[];annotations=[];offset=0
    for line in PrettyPrinter(f,result.getCCodeMarkup(),None).getLines():
        indent=str(line.getIndentString());parts.append(indent);offset+=utf16(indent)
        for token in line.getAllTokens():
            text=str(token.getText());start=offset;parts.append(text);offset+=utf16(text)
            ann=dict(start=start,end=offset,coordinateEncoding='utf16',type='variable' if token.isVariableRef() else 'syntax_highlight',name=text,syntaxHighlight=str(token.getSyntaxType()))
            addr=token.getMinAddress()
            if addr is not None: ann.update(offset=a(addr),addressSpace=space(addr))
            op=token.getPcodeOp()
            if isinstance(token,ClangFuncNameToken) and op is not None and op.getOpcode()==PcodeOp.CALL and op.getNumInputs()>0:
                target=op.getInput(0).getAddress();ann.update(offset=a(target),addressSpace=space(target),type='function_name')
                annotations.append(dict(start=start,end=offset,coordinateEncoding='utf16',type='offset',offset=a(op.getSeqnum().getTarget()),addressSpace=space(op.getSeqnum().getTarget())))
            annotations.append(ann)
        parts.append('\n');offset+=1
    return dict(code=''.join(parts),rawCode=str(result.getDecompiledFunction().getC()),annotations=annotations,addressMap={})

class Decompiler:
    """Retain one bounded native result, serialize only the requested representation.

    The native result necessarily contains the decompiler's HighFunction. Keeping
    one result permits C -> high IR reuse without enumerating High P-code on C
    requests. Native payload is capped at Ghidra's default 50 MiB; serialized retained fields have
    a separate 16 MiB budget. Native result count is deliberately one, since Java
    AST heap size cannot be inferred accurately from its serialized C size.
    """
    def __init__(self,program,metrics):
        from ghidra.app.decompiler import DecompInterface
        self.interface=DecompInterface();self.metrics=metrics;self.cache=OrderedDict();self.bytes=0
        # DecompileProcess already bounds native replies at 50 MiB. Do not set
        # DecompileOptions just to repeat that cap: its Java defaults enable
        # readonly propagation, unlike the native defaults used by Headless.
        if not self.interface.openProgram(program):
            message=str(self.interface.getLastMessage());self.interface.dispose();raise WorkerError('DecompilerOpenFailed',message)
        metrics['decompilerOpens']+=1
        metrics['highExports']=0
    def get(self,f,revision,timeout,monitor,stage='code'):
        key=(revision,space(f.getEntryPoint()),a(f.getEntryPoint()),timeout)
        if key in self.cache:
            self.metrics['cacheHits']+=1
            entry=self.cache[key]
        else:
            start=time.monotonic();self.metrics['decompilations']+=1;self.metrics['decompileCalls']+=1
            result=self.interface.decompileFunction(f,timeout,monitor)
            self.metrics['nativeDecompileMs']=(time.monotonic()-start)*1000
            if not result.decompileCompleted() or result.getDecompiledFunction() is None: raise WorkerError('DecompileFailed',str(result.getErrorMessage()))
            entry={'native':result,'code':None,'high':None}
            self.cache.clear();self.bytes=0;self.cache[key]=entry
        if stage=='native': return entry['native']
        if entry[stage] is not None: return entry[stage]
        if stage=='high':
            self.metrics['highExports']+=1
            high=entry['native'].getHighFunction()
            if high is None: raise WorkerError('HighUnavailable','Decompiler returned no HighFunction')
            data=bounded(pcode(op) for op in high.getPcodeOps())
        else:
            data=render(f,entry['native'])
        size=len(json.dumps(data,ensure_ascii=False).encode())
        if self.bytes+size<=16*1024*1024:
            entry[stage]=data;self.bytes+=size
        return data
    def clear(self):
        self.cache.clear();self.bytes=0;self.interface.flushCache()
    def close(self): self.cache.clear();self.bytes=0;self.interface.dispose()
