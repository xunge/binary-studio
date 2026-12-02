"""Persistent CFGFast queries. Synthetic extern functions are excluded."""
from protocol import WorkerError,hx

CFG_KEYS={'normalize','data_references','resolve_indirect_jumps','force_complete_scan','function_prologues','start_at_entry'}


def config_options(value):
    if not isinstance(value,dict) or any(k not in CFG_KEYS or type(v) is not bool for k,v in value.items()):
        raise WorkerError('InvalidConfiguration','CFGFast options must be allowlisted boolean values')
    return {'normalize':True,'data_references':True,**value}


def real_function(session, f):
    raw=f.addr & ~1 if session.project.arch.name.startswith('ARM') else f.addr
    return not f.is_simprocedure and not getattr(f,'is_alignment',False) and session.project.loader.find_object_containing(raw) is session.project.loader.main_object


def block_range(block, fallback_thumb=False):
    thumb=bool(getattr(block,'thumb',fallback_thumb))
    byte_address=block.addr & ~1 if thumb else block.addr
    return {'start':hx(byte_address),'end':hx(byte_address+block.size),'addressSpace':'ram',
            'blockAddress':hx(block.addr),'instructionMode':'thumb' if thumb else 'default'}


def functions(session):
    session.require_cfg()
    result=[]
    for f in session.project.kb.functions.values():
        if not real_function(session,f): continue
        ranges=[]
        for block in sorted(f.blocks,key=lambda b:b.addr):
            if not block.size: continue
            ranges.append(block_range(block,getattr(f,'is_thumb',False)))
        if not ranges: continue
        result.append({'name':f.name,'address':hx(f.addr),'size':str(sum(int(r['end'],16)-int(r['start'],16) for r in ranges)),
                       'bits':session.project.arch.bits,'type':'plt' if f.is_plt else ('recovered' if f.name.startswith('sub_') else 'function'),
                       'external':False,'thunk':bool(f.is_plt),'addressSpace':'ram','ranges':ranges,
                       'instructionMode':'thumb' if getattr(f,'is_thumb',False) else 'default','byteAddress':hx(f.addr & ~1 if getattr(f,'is_thumb',False) else f.addr),'analysisSource':'CFGFast'})
    return sorted(result,key=lambda f:int(f['address'],16))


def get_function(session, addr):
    session.require_cfg()
    f=session.project.kb.functions.get(addr)
    if f is None or not real_function(session,f): raise WorkerError('FunctionNotFound',f'No main-object function at {hx(addr)}')
    return f


def instruction(block, ins, project):
    i=ins.insn
    groups=set(i.groups)
    kind='return' if 3 in groups else ('call' if 2 in groups else ('branch' if 1 in groups else 'ordinary'))
    thumb=bool(getattr(block,'thumb',False))
    result={'address':hx(i.address),'byteAddress':hx(i.address & ~1 if thumb else i.address),'instructionMode':'thumb' if thumb else 'default',
            'bytes':bytes(i.bytes).hex(),'size':i.size,'mnemonic':i.mnemonic,'operands':i.op_str,'addressSpace':'ram','flowType':kind}
    # Capstone's immediate operand is authoritative, unlike parsing display text.
    if kind in ('branch','call'):
        try:
            if i.operands and i.operands[-1].type==2 and i.operands[-1].imm>=0: result['jump']=hx(i.operands[-1].imm)
        except (AttributeError,ValueError): pass
    return result


def disassembly(session,addr):
    f=get_function(session,addr)
    return [instruction(b,i,session.project) for b in sorted(f.blocks,key=lambda b:b.addr) for i in b.capstone.insns]


def graph(session,addr):
    f=get_function(session,addr)
    edges=[]
    for source,target,data in f.transition_graph.edges(data=True):
        edge={'source':hx(source.addr),'target':hx(target.addr),'kind':str(data.get('type') or data.get('jumpkind') or 'unknown')}
        edge['angrData']={k:v for k,v in data.items() if isinstance(v,(str,bool,float)) or v is None}
        edges.append(edge)
    blocks=[]
    for b in sorted(f.blocks,key=lambda b:b.addr):
        vex=b.vex
        exits={s.dst.value for s in vex.statements if s.tag=='Ist_Exit' and hasattr(s.dst,'value')}
        constant_next=getattr(getattr(vex.next,'con',None),'value',None)
        for e in edges:
            if e['source']!=hx(b.addr): continue
            e['angrKind']=e['kind']
            target=int(e['target'],16)
            if target in exits: e['kind']='jump'
            elif exits and target==constant_next: e['kind']='fail'
            elif e['kind']=='transition' and target==constant_next: e['kind']='fallthrough' if target==b.addr+b.size else 'jump'
            e['jumpkind']=vex.jumpkind
        region=block_range(b)
        blocks.append({'address':hx(b.addr),'byteAddress':region['start'],'instructionMode':region['instructionMode'],'ranges':[region],
                       'addressSpace':'ram','size':str(b.size),'instructions':[instruction(b,i,session.project) for i in b.capstone.insns],
                       'edges':[{'target':e['target'],'kind':e['kind']} for e in edges if e['source']==hx(b.addr)]})
    return {'blocks':blocks,'edges':edges,'scope':'function-transition-graph'}


def call_graph(session,addr):
    get_function(session,addr)
    g=session.project.kb.functions.callgraph
    selected={addr}|set(g.predecessors(addr))|set(g.successors(addr))
    nodes=[]
    for a in sorted(selected):
        f=session.project.kb.functions.get(a)
        nodes.append({'address':hx(a),'name':f.name if f else hx(a),'addressSpace':'ram' if f and real_function(session,f) else 'extern'})
    edges=[{'source':hx(a),'target':hx(b)} for a,b in g.edges() if a in selected and b in selected and (a==addr or b==addr)]
    unresolved=[]
    f=session.project.kb.functions.get(addr)
    for site in f.get_call_sites():
        if f.get_call_target(site) is None: unresolved.append({'source':hx(addr),'callSite':hx(site)})
    return {'nodes':nodes,'edges':edges,'unresolved':unresolved}
