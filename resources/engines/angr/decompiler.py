"""Real angr decompilation; no heuristic address annotations."""
from protocol import WorkerError
from analysis import get_function


def options(value):
    if not isinstance(value,dict) or set(value)-{'optimizationPreset','maxFunctionBytes'}:
        raise WorkerError('InvalidConfiguration','Unknown decompiler option')
    preset=value.get('optimizationPreset','default')
    maximum=value.get('maxFunctionBytes',1048576)
    if preset not in ('default','fast') or type(maximum) is not int or not 64<=maximum<=16777216:
        raise WorkerError('InvalidConfiguration','Invalid decompiler preset or maximum function bytes')
    return {'optimizationPreset':preset,'maxFunctionBytes':maximum}


def decompile(session,addr):
    if addr in session.decompiled:
        session.cache_hit=True
        session.decompiled.move_to_end(addr)
        return session.decompiled[addr]
    f=get_function(session,addr)
    if sum(b.size for b in f.blocks)>session.decompiler_options['maxFunctionBytes']:
        raise WorkerError('ComplexityLimit','Function exceeds configured maxFunctionBytes')
    import time
    start=time.monotonic()
    result=session.project.analyses.Decompiler(f,cfg=session.cfg.model,preset=session.decompiler_options['optimizationPreset'])
    session.timings['decompileMs']=(time.monotonic()-start)*1000
    session.decompiled[addr]=result
    # Bound our retained graphs and angr's own decompilation KB together.
    while len(session.decompiled)>8:
        old,_=session.decompiled.popitem(last=False)
        try: del session.project.kb.decompilations[(old,'pseudocode')]
        except (KeyError,TypeError): pass
    return result


def result(session,addr):
    dec=decompile(session,addr)
    code=getattr(dec.codegen,'text',None)
    if not isinstance(code,str) or not code.strip():
        raise WorkerError('DecompilationFailed', 'angr produced no pseudocode: '+str(getattr(dec,'errors',[]))[:2000])
    annotations=address_annotations(dec.codegen,code)
    session.mapping_supported=bool(annotations)
    if not annotations:
        session.warnings.append('AddressMappingUnsupported: codegen supplied no validated instruction position mappings')
    return {'code':code,'rawCode':code,'annotations':annotations,'addressMap':{}}


def utf16_offset(text, index):
    return len(text[:index].encode('utf-16-le'))//2


def address_annotations(codegen, code):
    """angr CConstruct.c_repr advances pos by len(s): Python Unicode indices.

    Use only actual map_pos_to_addr objects bearing ins_addr; never infer a
    machine address from line numbers or adjacent text. Unknown code generators
    conservatively return no annotations.
    """
    from protocol import hx
    if type(codegen).__module__ != 'angr.analyses.decompiler.structured_codegen.c': return []
    mapping=getattr(codegen,'map_pos_to_addr',None)
    if mapping is None or not hasattr(mapping,'items'): return []
    anchors=[]
    for _,element in mapping.items():
        start,length=element.start,element.length
        tags=getattr(element.obj,'tags',None)
        addr=tags.get('ins_addr') if isinstance(tags,dict) else None
        if type(start) is not int or type(length) is not int or type(addr) is not int or not (0<=start<start+length<=len(code)) or not 0<=addr<2**64: continue
        anchors.append((start,start+length,addr))
    # Convert each source span once; avoid quadratic prefix copies on large C.
    positions={};previous=0;units=0
    for point in sorted({p for start,end,_ in anchors for p in (start,end)}):
        units+=len(code[previous:point].encode('utf-16-le'))//2
        positions[point]=units;previous=point
    return [{'start':positions[start],'end':positions[end],'type':'offset','offset':hx(addr),
             'addressSpace':'ram','coordinateEncoding':'utf16'} for start,end,addr in anchors]
