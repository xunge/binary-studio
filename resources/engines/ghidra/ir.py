"""Real low and SSA high P-code serialization; high stage is explicitly requested."""
import json
from analysis import a,space,bounded

def varnode(v):
    return dict(addressSpace=space(v.getAddress()),offset=hex(int(v.getOffset())&((1<<64)-1)),size=int(v.getSize()),kind='constant' if v.isConstant() else 'register' if v.isRegister() else 'stack' if v.getAddress().isStackAddress() else 'unique' if v.isUnique() else 'memory')
def pcode(op):
    result=dict(opcode=str(op.getMnemonic()),sequence=int(op.getSeqnum().getTime()),address=a(op.getSeqnum().getTarget()),addressSpace=space(op.getSeqnum().getTarget()),inputs=[varnode(v) for v in op.getInputs()])
    if op.getOutput() is not None: result['output']=varnode(op.getOutput())
    if hasattr(op,'getParent') and op.getParent() is not None: result['basicBlock']=a(op.getParent().getStart())
    return result

def export(program,f,high=None):
    low=bounded(pcode(op) for i in program.getListing().getInstructions(f.getBody(),True) for op in i.getPcode())
    return dict(language='pcode',instructions=[dict(address=row['address'],text=json.dumps(row,separators=(',',':'))) for row in low],pcode=low,high=high or [])


def page(program,f,offset,limit,high=None,detail_offset=None,detail_limit=32768):
    """Walk backend iterators, materializing only this bounded page."""
    from ghidra.program.model.block import BasicBlockModel
    from ghidra.util.task import TaskMonitor
    model=BasicBlockModel(program)
    def operations():
        if high is not None:
            for op in high.getPcodeOps(): yield pcode(op)
        else:
            for inst in program.getListing().getInstructions(f.getBody(),True):
                block=model.getFirstCodeBlockContaining(inst.getAddress(),TaskMonitor.DUMMY)
                for op in inst.getPcode():
                    row=pcode(op)
                    if block is not None: row['basicBlock']=a(block.getFirstStartAddress())
                    yield row
    rows=[];size=0
    for index,row in enumerate(operations()):
        if index<offset: continue
        if detail_offset is not None:
            text=json.dumps(row,ensure_ascii=True,separators=(',',':'));end=min(len(text),detail_offset+detail_limit)
            return dict(text=text[detail_offset:end],nextOffset=end if end<len(text) else None)
        encoded=len(json.dumps(row).encode())
        if encoded>32768:
            row={key:value for key,value in row.items() if key in ('opcode','sequence','address','addressSpace','basicBlock')}
            row.update(truncated=True,detailAvailable=True);encoded=len(json.dumps(row).encode())
        if len(rows)>=limit or size+encoded>2*1024*1024: return dict(operations=rows,nextOffset=index)
        rows.append(row);size+=encoded
    return dict(operations=rows)
