"""Read-only Program queries. No query invokes the native decompiler."""
from pathlib import Path
from protocol import WorkerError, address

MAX_ITEMS = 200000

def iterate(values):
    if hasattr(values,'hasNext'):
        while values.hasNext(): yield values.next()
    else: yield from values

def bounded(values, limit=MAX_ITEMS):
    out=[]
    for value in values:
        if len(out)>=limit: raise WorkerError('ResultLimit','Query exceeded bounded item limit; narrow the query')
        out.append(value)
    return out

def a(addr): return hex(int(addr.getOffset()) & ((1<<64)-1))
def space(addr): return str(addr.getAddressSpace().getName())
def ranges(body):
    return [dict(start=a(r.getMinAddress()),end=hex(int(str(r.getMaxAddress().getOffsetAsBigInteger()))+1),addressSpace=space(r.getMinAddress())) for r in body.getAddressRanges()]
def resolve(program,p):
    factory=program.getAddressFactory()
    sp=factory.getAddressSpace(p['addressSpace']) if 'addressSpace' in p else factory.getDefaultAddressSpace()
    if sp is None: raise WorkerError('InvalidAddressSpace','Unknown address space')
    addr=sp.getAddress(p['address'][2:],16)
    if addr is None or int(addr.getOffset())&((1<<64)-1)!=address(p['address']): raise WorkerError('InvalidAddress','Address outside space')
    return addr

def function(program,p):
    addr=resolve(program,p);f=program.getFunctionManager().getFunctionAt(addr)
    if f is None: raise WorkerError('FunctionNotFound','No function at requested entry')
    return f

def function_row(program,f):
    return dict(name=str(f.getName()),address=a(f.getEntryPoint()),addressSpace=space(f.getEntryPoint()),size=str(f.getBody().getNumAddresses()),bits=int(program.getLanguage().getLanguageDescription().getSize()),type='external' if f.isExternal() else 'thunk' if f.isThunk() else 'function',ranges=ranges(f.getBody()),namespace=str(f.getParentNamespace().getName(True)),external=bool(f.isExternal()),thunk=bool(f.isThunk()),callingConvention=str(f.getCallingConventionName()) if f.getCallingConventionName() else None,signature=str(f.getSignature()))

def instruction(i):
    from ghidra.program.model.listing import CommentType
    flows=i.getFlows();fall=i.getFallThrough();comment=i.getComment(CommentType.EOL)
    return dict(address=a(i.getAddress()),addressSpace=space(i.getAddress()),size=int(i.getLength()),bytes=' '.join(f'{int(b)&255:02x}' for b in i.getBytes()),mnemonic=str(i.getMnemonicString()),operands=', '.join(str(i.getDefaultOperandRepresentation(n)) for n in range(i.getNumOperands())),flowType=str(i.getFlowType()),jump=a(flows[0]) if len(flows) else None,fail=a(fall) if fall is not None else None,comment=str(comment) if comment is not None else None)

def instructions(program,body,count=MAX_ITEMS):
    return bounded((instruction(i) for i in program.getListing().getInstructions(body,True)),count)

def kind(flow): return 'indirect' if flow.isComputed() else 'conditional' if flow.isConditional() else 'fail' if flow.isFallthrough() else 'jump' if flow.isJump() else 'call' if flow.isCall() else 'unknown'

def persisted_switches(program,f):
    """Read the analyzer's persisted proof, never infer a switch from fan-out.

    Ghidra 12.2 DecompilerSwitchAnalysisCmd.labelSwitch writes ANALYSIS
    label switchD in namespace switchD_<address>. This survives auto-analysis.
    A computed jump without that evidence remains indirect.
    """
    from ghidra.program.model.symbol import SourceType
    switches=[];symbols=program.getSymbolTable()
    for inst in program.getListing().getInstructions(f.getBody(),True):
        if not inst.getFlowType().isComputed() or not inst.getFlowType().isJump(): continue
        addr=inst.getAddress()
        for sym in symbols.getSymbols(addr):
            if sym.getName(False)=='switchD' and sym.getSource()==SourceType.ANALYSIS and str(sym.getParentNamespace().getName())=='switchD_'+str(addr):
                switches.append(addr);break
    return switches

def cfg(program,f,monitor):
    from ghidra.program.model.block import BasicBlockModel
    blocks=[];edges=[];switches=persisted_switches(program,f)
    for b in BasicBlockModel(program).getCodeBlocksContaining(f.getBody(),monitor):
        if len(blocks)>=MAX_ITEMS: raise WorkerError('ResultLimit','Too many blocks')
        start=a(b.getFirstStartAddress());local=[]
        for r in iterate(b.getDestinations(monitor)):
            if r.getFlowType().isCall(): continue
            row=dict(kind='switch' if any(b.contains(addr) for addr in switches) else kind(r.getFlowType()))
            dest=r.getDestinationAddress()
            if dest is not None: row['target']=a(dest)
            local.append(row);edges.append(dict(source=start,**row))
        if b.getFlowType().isComputed() and not local:
            local.append({'kind':'indirect'});edges.append(dict(source=start,kind='indirect'))
        blocks.append(dict(address=start,size=str(b.getNumAddresses()),ranges=ranges(b),instructions=instructions(program,b),edges=local))
    return dict(blocks=blocks,edges=edges)

def callgraph(program,f,monitor):
    called=list(f.getCalledFunctions(monitor));calling=list(f.getCallingFunctions(monitor));related={}
    for fn in [f]+called+calling: related[(space(fn.getEntryPoint()),a(fn.getEntryPoint()))]=fn
    nodes=[dict(address=a(fn.getEntryPoint()),addressSpace=space(fn.getEntryPoint()),name=str(fn.getName())) for fn in related.values()]
    def edge(src,dst): return dict(source=a(src.getEntryPoint()),target=a(dst.getEntryPoint()),sourceSpace=space(src.getEntryPoint()),targetSpace=space(dst.getEntryPoint()))
    unresolved=[dict(source=a(f.getEntryPoint()),callSite=a(i.getAddress())) for i in program.getListing().getInstructions(f.getBody(),True) if i.getFlowType().isCall() and not len(i.getFlows())]
    return dict(nodes=nodes,edges=[edge(f,x) for x in called]+[edge(x,f) for x in calling],unresolved=unresolved)

def reference(r): return dict(**{'from':a(r.getFromAddress()),'to':a(r.getToAddress())},fromSpace=space(r.getFromAddress()),toSpace=space(r.getToAddress()),type=str(r.getReferenceType()))
def refs(program,addr):
    rm=program.getReferenceManager()
    return {'to':bounded(reference(r) for r in rm.getReferencesTo(addr)),'from':bounded(reference(r) for r in rm.getReferencesFrom(addr))}

def metadata(program,path):
    from ghidra.framework import Application
    sections=[];segments=[]
    for b in program.getMemory().getBlocks():
        perm=('r' if b.isRead() else '-')+('w' if b.isWrite() else '-')+('x' if b.isExecute() else '-')
        sections.append(dict(name=str(b.getName()),address=a(b.getStart()),addressSpace=space(b.getStart()),offset='0x0',size=str(b.getSize()),vsize=str(b.getSize()),permissions=perm,type='Ghidra Memory Block',source='ghidra-memory-block'))
        for src in b.getSourceInfos():
            file=src.getFileBytes().isPresent();offset=int(src.getFileBytes().get().getFileOffset()+src.getFileBytesOffset()) if file else 0
            segments.append(dict(name=str(b.getName()),address=a(src.getMinAddress()),addressSpace=space(src.getMinAddress()),offset=hex(offset),size=str(src.getLength() if file else 0),fileSize=str(src.getLength() if file else 0),virtualSize=str(src.getLength()),vsize=str(src.getLength()),permissions=perm,mapping='file-backed' if file else 'zero-fill' if not b.isInitialized() else 'unmapped',type='Ghidra FileBytes mapping',source='ghidra-memory-source'))
    functions=bounded(function_row(program,f) for f in program.getFunctionManager().getFunctions(True))
    strings=[]
    for d in program.getListing().getDefinedData(True):
        if d.hasStringValue() and d.getValue() is not None:
            text=str(d.getValue());strings.append(dict(address=a(d.getAddress()),size=int(d.getLength()),length=len(text.encode('utf-16-le'))//2,string=text,type=str(d.getDataType().getName())))
            if len(strings)>MAX_ITEMS: raise WorkerError('ResultLimit','Too many strings')
    symbols=[];imports=[];exports=[];st=program.getSymbolTable()
    for sym in st.getAllSymbols(True):
        addr=sym.getAddress()
        if not addr.isMemoryAddress() and not sym.isExternal(): continue
        row=dict(name=str(sym.getName(True)),address=a(addr),addressSpace=space(addr),type=str(sym.getSymbolType()));symbols.append(row)
        if sym.isExternal(): imports.append(dict(name=row['name'],addressSpace=row['addressSpace'],type=row['type']))
        elif st.isExternalEntryPoint(addr): exports.append(row)
        if len(symbols)>MAX_ITEMS: raise WorkerError('ResultLimit','Too many symbols')
    entries=st.getExternalEntryPointIterator();entry=entries.next() if entries.hasNext() else None;lang=program.getLanguage()
    info=dict(path=path,name=Path(path).name,format=str(program.getExecutableFormat()),arch=str(lang.getProcessor()),bits=int(lang.getLanguageDescription().getSize()),endian='big' if lang.isBigEndian() else 'little',entry=a(entry) if entry is not None else '0x0',base=a(program.getImageBase()),addressSpace=space(program.getImageBase()),languageId=str(program.getLanguageID()),compilerSpec=str(program.getCompilerSpec().getCompilerSpecID()),size=str(Path(path).stat().st_size),engineVersion=str(Application.getApplicationVersion()),engineId='ghidra',decompilerAvailable=True)
    return dict(info=info,functions=functions,strings=strings,symbols=symbols,imports=imports,exports=exports,sections=sections,segments=segments)
