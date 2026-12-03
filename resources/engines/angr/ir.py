"""Bounded, cursor-authenticated VEX and actual Clinic cc_graph AIL pages."""
import base64
import hashlib
import hmac
import json
from protocol import WorkerError,hx
from analysis import get_function
from decompiler import decompile


def cursor(session,binding,position):
    raw=json.dumps([binding,position],separators=(',',':')).encode()
    return base64.urlsafe_b64encode(raw+hmac.digest(session.cursor_key,raw,'sha256')).decode().rstrip('=')


def decode(session,value,binding):
    try:
        raw=base64.urlsafe_b64decode(value+'='*(-len(value)%4))
        content,signature=raw[:-32],raw[-32:]
        if not hmac.compare_digest(signature,hmac.digest(session.cursor_key,content,'sha256')): raise ValueError()
        found,position=json.loads(content)
        if found!=binding or not isinstance(position,list) or len(position)!=2 or any(type(i) is not int or i<0 for i in position): raise ValueError()
        return position
    except Exception:
        raise WorkerError('InvalidCursor','IR cursor is invalid, belongs to another request, or was invalidated by analysis') from None


def safe_attr(obj,key,default=None):
    try: return getattr(obj,key,default)
    except (AttributeError,ValueError,TypeError,RuntimeError): return default


def json_bytes(value):
    return len(json.dumps(value,ensure_ascii=False,allow_nan=False).encode('utf-8'))


def bounded_text(text,maximum):
    encoded=text.encode('utf-8')
    if len(encoded)<=maximum: return text,False,len(encoded)
    marker='… [truncated]'
    head=encoded[:max(0,maximum-len(marker.encode()))].decode('utf-8',errors='ignore')
    return head+marker,True,len(encoded)


def expression(obj,depth=0,*,max_nodes=128,text_limit=512):
    """Preserve real hierarchy with a global node bound, not only per-node arity.

    Text limits count UTF-8 bytes. Every omission is recorded on the root;
    none of these returned dictionaries mutate the backend expression objects.
    """
    state={'remaining':max_nodes,'reasons':set()}

    def text(value):
        value,cut,_=bounded_text(str(value),text_limit)
        if cut: state['reasons'].add('expression-text-bytes')
        return value

    def walk(value,level):
        if state['remaining']<=0:
            state['reasons'].add('expression-node-limit')
            return {'truncated':True}
        state['remaining']-=1
        if value is None or isinstance(value,(bool,float)): return value
        if isinstance(value,(str,int)): return text(value)
        kind=text(safe_attr(value,'kind_name',type(value).__name__))
        if level>=6:
            state['reasons'].add('expression-depth-limit')
            return {'kind':kind,'truncated':True}
        if isinstance(value,(tuple,list)):
            children=[]
            for index,child in enumerate(value):
                if index>=24 or state['remaining']<=0:
                    state['reasons'].add('expression-arity-or-node-limit')
                    children.append({'truncated':True,'omittedCount':len(value)-index})
                    break
                children.append(walk(child,level+1))
            return children
        result={'kind':kind,'text':text(value)}
        for key in ('op','bits','tmp','offset','endness','ty','reg_offset','value'):
            scalar=safe_attr(value,key)
            if scalar is not None and isinstance(scalar,(str,bool,int)):
                result[key]=scalar if isinstance(scalar,bool) else text(scalar)
        for key in ('operands','args','data','addr','src','dst','condition','target','true_target','false_target','ret_exprs','operand'):
            child=safe_attr(value,key)
            if child is None or child is value: continue
            if state['remaining']<=0:
                state['reasons'].add('expression-node-limit')
                break
            result[key]=walk(child,level+1)
        return result

    result=walk(obj,depth)
    if state['reasons'] and isinstance(result,dict):
        result['truncated']=True
        result['truncationReasons']=sorted(state['reasons'])
    return result


def bounded_expression(obj,maximum):
    nodes=128;text_limit=512
    while True:
        result=expression(obj,max_nodes=nodes,text_limit=text_limit)
        if json_bytes(result)<=maximum: return result
        if nodes==1 and text_limit==32:
            return {'kind':str(safe_attr(obj,'kind_name',type(obj).__name__)),
                    'truncated':True,'truncationReasons':['expression-byte-budget']}
        nodes=max(1,nodes//2);text_limit=max(32,text_limit//2)


_TRUNCATION_WARNING='IRTruncated: statement text or expression details were shortened by response/structure limits; original backend IR is unchanged'


def page(session,params):
    from protocol import address,response
    addr=address(params.get('address'))
    lang=params.get('language')
    limit=params.get('limit',200)
    if lang not in ('vex','ail') or type(limit) is not int or not 1<=limit<=500:
        raise WorkerError('InvalidParams','IR language must be vex or ail and limit 1..500')
    function=get_function(session,addr)
    stage='vex-lifted' if lang=='vex' else 'clinic-cc-graph'
    binding=[session.session_id,session.revision,hx(addr),lang,stage]
    position=decode(session,params['cursor'],binding) if params.get('cursor') else [0,0]
    if lang=='vex':
        blocks=sorted(function.block_addrs_set)
    else:
        dec=decompile(session,addr)
        graph=getattr(getattr(dec,'clinic',None),'cc_graph',None)
        if graph is None: raise WorkerError('UnsupportedCapability','angr did not expose a successful Clinic cc_graph','unsupported')
        blocks=sorted(graph.nodes,key=lambda block:(block.addr,getattr(block,'idx',0) or 0))
    bi,si=position
    if bi>len(blocks): raise WorkerError('InvalidCursor','IR block cursor is outside this function')
    statements=[];metadata=[];warnings=[]
    statement_bytes=0;block_bytes=0;full=False
    # A protocol request ID is at most 128 Unicode characters. Four-byte scalars
    # reserve the worst UTF-8 encoding, while session ID uses its actual content.
    envelope_request={'requestId':'\U0010ffff'*128,'sessionId':session.session_id}

    def make_result(next_position,items=None,regions=None,page_warnings=None):
        result={'language':lang,'instructions':[],'sessionId':session.session_id,'analysisRevision':session.revision,
                'functionAddress':hx(addr),'stage':stage,'statements':items if items is not None else statements,
                'blocks':regions if regions is not None else metadata,'warnings':page_warnings if page_warnings is not None else warnings}
        if next_position[0]<len(blocks): result['nextCursor']=cursor(session,binding,next_position)
        return result

    def envelope(result,page_warnings):
        combined=list(session.warnings)
        combined.extend(warning for warning in page_warnings if warning not in combined)
        return response(envelope_request,result,combined,status='partial' if combined else 'success')

    def fits(next_position,item_bytes,region_bytes,item_count,region_count,page_warnings):
        # JSON array brackets already exist in the empty template. Add exact
        # encoded element sizes and the default serializer's comma-space bytes.
        # This checks the whole envelope without repeatedly serializing all prior
        # statements or building a function-sized intermediate representation.
        template=make_result(next_position,[],[],page_warnings)
        size=json_bytes(envelope(template,page_warnings))+1
        size+=item_bytes+max(0,item_count-1)*2
        size+=region_bytes+max(0,region_count-1)*2
        return size<=session.max_response_bytes

    while bi<len(blocks) and len(statements)<limit and len(metadata)<limit:
        block=session.project.factory.block(blocks[bi]) if lang=='vex' else blocks[bi]
        irsb=block.vex if lang=='vex' else block
        source=irsb.statements
        if si>len(source): raise WorkerError('InvalidCursor','IR statement cursor is outside this block')
        block_meta={'address':hx(block.addr),'addressSpace':'ram','rawText':''}
        block_warning=False
        if lang=='vex':
            next_text,cut,_=bounded_text(str(irsb.next),2048)
            block_meta.update(next=next_text,jumpkind=irsb.jumpkind)
            if cut: block_meta['rawTextTruncated']=True;block_warning=True
        block_lines=[];raw_bytes=0;current_block_bytes=0;accepted=False
        imark=None
        if lang=='vex':
            for previous in source[:si]:
                if previous.tag=='Ist_IMark': imark=previous.addr+previous.delta
        if not source or si==len(source):
            page_warnings=warnings+([_TRUNCATION_WARNING] if block_warning and _TRUNCATION_WARNING not in warnings else [])
            size=json_bytes(block_meta)
            if not fits([bi+1,0],statement_bytes,block_bytes+size,len(statements),len(metadata)+1,page_warnings): break
            metadata.append(block_meta);block_bytes+=size;warnings=page_warnings;bi+=1;si=0
            continue
        while si<len(source) and len(statements)<limit:
            statement=source[si]
            if lang=='vex' and statement.tag=='Ist_IMark': imark=statement.addr+statement.delta
            ins_addr=imark if lang=='vex' else safe_attr(statement,'tags',{}).get('ins_addr')
            original_text=str(statement)
            text_limit=min(8192,session.max_response_bytes//8)
            detail_limit=min(32768,session.max_response_bytes//4)
            while True:
                text,text_cut,original_bytes=bounded_text(original_text,text_limit)
                details=bounded_expression(statement,detail_limit)
                truncated=text_cut or bool(details.get('truncated'))
                if truncated:
                    details['truncated']=True
                    details['truncation']={'originalTextBytes':original_bytes,'returnedTextBytes':len(text.encode()),
                                           'expressionByteBudget':detail_limit,'textTruncated':text_cut}
                item={'id':f'{session.revision}:{lang}:{bi}:{si}','index':si,
                      'kind':statement.tag if lang=='vex' else str(safe_attr(statement,'kind_name',type(statement).__name__)),
                      'text':text,'blockAddress':hx(block.addr),'addressSpace':'ram','mapped':isinstance(ins_addr,int),'details':details}
                if isinstance(ins_addr,int): item['address']=hx(ins_addr)
                if lang=='vex':
                    tmp=safe_attr(statement,'tmp')
                    if isinstance(tmp,int):
                        try: item['type']=str(irsb.tyenv.lookup(tmp))
                        except (KeyError,IndexError): pass
                    data=safe_attr(statement,'data')
                    op=safe_attr(data,'op') if data is not None else None
                    if op is not None: item['opcode']=str(op)
                next_position=[bi+1,0] if si+1>=len(source) else [bi,si+1]
                page_warnings=list(warnings)
                if (truncated or block_warning) and _TRUNCATION_WARNING not in page_warnings:
                    page_warnings.append(_TRUNCATION_WARNING)
                candidate_meta=dict(block_meta)
                if text_cut: candidate_meta['rawTextTruncated']=True
                # rawText duplicates page-local text; count its exact escaped
                # bytes, including escaped newlines, before accepting even item 1.
                candidate_raw=raw_bytes+json_bytes(text)-2+(2 if block_lines else 0)
                candidate_block_bytes=json_bytes(candidate_meta)+candidate_raw
                item_size=json_bytes(item)
                if fits(next_position,statement_bytes+item_size,block_bytes+candidate_block_bytes,
                        len(statements)+1,len(metadata)+1,page_warnings): break
                if statements:
                    full=True;break
                # An oversized first statement must make progress. Return an
                # explicitly shortened representation, never an empty same cursor.
                if text_limit<=128 and detail_limit<=512:
                    raise WorkerError('IRBudgetTooSmall','IR metadata cannot fit the configured response frame')
                text_limit=max(128,text_limit//2);detail_limit=max(512,detail_limit//2)
            if full: break
            statements.append(item);statement_bytes+=item_size;warnings=page_warnings
            block_lines.append(text);raw_bytes=candidate_raw;block_meta=candidate_meta
            current_block_bytes=candidate_block_bytes;accepted=True;si+=1
        if accepted:
            block_meta['rawText']='\n'.join(block_lines)
            metadata.append(block_meta);block_bytes+=current_block_bytes
        if full: break
        if si>=len(source): bi+=1;si=0
        else: break
    result=make_result([bi,si])
    # One final bounded serialization checks the incremental accounting and
    # includes duplicate warning arrays, UTF-8, cursor and envelope overhead.
    if json_bytes(envelope(result,warnings))+1>session.max_response_bytes:
        raise WorkerError('IRBudgetTooSmall','IR page exceeded its exact response budget')
    session.warnings.extend(warning for warning in warnings if warning not in session.warnings)
    return result


def detail(session,params):
    from protocol import address
    lang=params.get('language');identity=params.get('statementId','').split(':')
    offset=params.get('offset',0);limit=params.get('limit',32768)
    if lang not in ('vex','ail') or len(identity)!=4 or identity[1]!=lang or any(not value.isdigit() for value in [identity[0],identity[2],identity[3]]) or int(identity[0])!=session.revision or type(offset) is not int or offset<0 or type(limit) is not int or not 1<=limit<=32768: raise WorkerError('InvalidParams','Invalid IR detail request')
    addr=address(params.get('address'));function=get_function(session,addr);bi,si=int(identity[2]),int(identity[3])
    if lang=='vex':
        blocks=sorted(function.block_addrs_set)
        if bi>=len(blocks): raise WorkerError('InvalidParams','IR block outside function')
        source=session.project.factory.block(blocks[bi]).vex.statements
    else:
        dec=decompile(session,addr);graph=getattr(getattr(dec,'clinic',None),'cc_graph',None)
        if graph is None: raise WorkerError('UnsupportedCapability','No Clinic AIL graph','unsupported')
        blocks=sorted(graph.nodes,key=lambda block:(block.addr,getattr(block,'idx',0) or 0))
        if bi>=len(blocks): raise WorkerError('InvalidParams','IR block outside function')
        source=blocks[bi].statements
    if si>=len(source): raise WorkerError('InvalidParams','IR operation outside block')
    raw=str(source[si]).encode('utf-16-le');start=offset*2;end=min(len(raw),start+limit*2)
    if end<len(raw) and end>=2 and 0xd800<=int.from_bytes(raw[end-2:end],'little')<=0xdbff:end-=2
    if end==start and start<len(raw):end=min(len(raw),start+4)
    return dict(text=raw[start:end].decode('utf-16-le'),nextOffset=end//2 if end<len(raw) else None)
