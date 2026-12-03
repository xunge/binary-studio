// Binary Studio's own headless export script. No target program is executed.
//@category BinaryStudio
import ghidra.app.util.headless.HeadlessScript;
import ghidra.framework.Application;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.block.*;
import ghidra.program.model.pcode.*;
import ghidra.program.model.lang.*;
import ghidra.program.util.DefaultLanguageService;
import ghidra.app.decompiler.*;
import ghidra.program.database.ProgramDB;
import ghidra.program.flatapi.FlatProgramAPI;
import java.util.*;
import java.nio.file.*;
import com.google.gson.Gson;

public class BinaryStudio extends HeadlessScript {
  Map<String,Object> m(Object... args) { Map<String,Object> out=new LinkedHashMap<>(); for(int i=0;i<args.length;i+=2) out.put((String)args[i],args[i+1]); return out; }
  String hex(long n) {return "0x"+Long.toUnsignedString(n,16);}
  String a(Address addr) {return hex(addr.getOffset());}
  String space(Address addr) {return addr.getAddressSpace().getName();}
  List<Object> ranges(AddressSetView body) {List<Object> out=new ArrayList<>(); for(AddressRange r:body.getAddressRanges()) out.add(m("start",a(r.getMinAddress()),"end","0x"+r.getMaxAddress().getOffsetAsBigInteger().add(java.math.BigInteger.ONE).toString(16),"addressSpace",space(r.getMinAddress()))); return out;}
  Map<String,Object> function(Function f) {return m("name",f.getName(),"address",a(f.getEntryPoint()),"addressSpace",space(f.getEntryPoint()),"size",Long.toString(f.getBody().getNumAddresses()),"bits",currentProgram.getLanguage().getLanguageDescription().getSize(),"type",f.isExternal()?"external":f.isThunk()?"thunk":"function","ranges",ranges(f.getBody()),"namespace",f.getParentNamespace().getName(true),"external",f.isExternal(),"thunk",f.isThunk(),"callingConvention",f.getCallingConventionName(),"signature",f.getSignature().toString());}
  Map<String,Object> instruction(Instruction i) throws Exception {StringBuilder bytes=new StringBuilder();for(byte b:i.getBytes()) {if(bytes.length()>0)bytes.append(' ');bytes.append(String.format("%02x",b&255));} StringJoiner ops=new StringJoiner(", ");for(int n=0;n<i.getNumOperands();n++)ops.add(i.getDefaultOperandRepresentation(n));Address[] flows=i.getFlows();return m("address",a(i.getAddress()),"addressSpace",space(i.getAddress()),"size",i.getLength(),"bytes",bytes.toString(),"mnemonic",i.getMnemonicString(),"operands",ops.toString(),"flowType",i.getFlowType().toString(),"jump",flows.length>0?a(flows[0]):null,"fail",i.getFallThrough()==null?null:a(i.getFallThrough()),"comment",i.getComment(CommentType.EOL));}
  List<Object> instructions(AddressSetView body) throws Exception {List<Object> out=new ArrayList<>();InstructionIterator it=currentProgram.getListing().getInstructions(body,true);while(it.hasNext()){monitor.checkCancelled();out.add(instruction(it.next()));}return out;}
  String kind(FlowType t) {return t.isComputed()?"indirect":t.isConditional()?"conditional":t.isFallthrough()?"fail":t.isJump()?"jump":t.isCall()?"call":"unknown";}
  Map<String,Object> cfg(Function f,Set<Address> switches) throws Exception {
    List<Object> blocks=new ArrayList<>(),edges=new ArrayList<>();BasicBlockModel model=new BasicBlockModel(currentProgram);
    CodeBlockIterator it=model.getCodeBlocksContaining(f.getBody(),monitor);
    while(it.hasNext()){CodeBlock b=it.next();String start=a(b.getFirstStartAddress());List<Object> local=new ArrayList<>();CodeBlockReferenceIterator dest=b.getDestinations(monitor);while(dest.hasNext()){CodeBlockReference r=dest.next();if(r.getFlowType().isCall())continue;String k=kind(r.getFlowType());for(Address switchAddress:switches)if(b.contains(switchAddress)){k="switch";break;}local.add(m("target",a(r.getDestinationAddress()),"kind",k));edges.add(m("source",start,"target",a(r.getDestinationAddress()),"kind",k));}if(b.getFlowType().isComputed()&&local.isEmpty()){local.add(m("kind","indirect"));edges.add(m("source",start,"kind","indirect"));}blocks.add(m("address",start,"size",Long.toString(b.getNumAddresses()),"ranges",ranges(b),"instructions",instructions(b),"edges",local));}
    return m("blocks",blocks,"edges",edges);
  }
  Map<String,Object> varnode(Varnode v) {return m("addressSpace",space(v.getAddress()),"offset",hex(v.getOffset()),"size",v.getSize(),"kind",v.isConstant()?"constant":v.isRegister()?"register":v.getAddress().isStackAddress()?"stack":v.isUnique()?"unique":"memory");}
  Map<String,Object> pcode(PcodeOp op) {List<Object> inputs=new ArrayList<>();for(Varnode v:op.getInputs())inputs.add(varnode(v));Map<String,Object> result=m("opcode",op.getMnemonic(),"sequence",op.getSeqnum().getTime(),"address",a(op.getSeqnum().getTarget()),"addressSpace",space(op.getSeqnum().getTarget()),"inputs",inputs);if(op.getOutput()!=null)result.put("output",varnode(op.getOutput()));if(op instanceof PcodeOpAST && ((PcodeOpAST)op).getParent()!=null)result.put("basicBlock",a(((PcodeOpAST)op).getParent().getStart()));return result;}
  Map<String,Object> irPage(Function f,boolean high,int offset,int limit,int timeout,int detailOffset,int detailLimit) throws Exception {
    List<Object> rows=new ArrayList<>(); int index=0,bytes=0; DecompInterface decompiler=null;
    try {
      Iterator<? extends PcodeOp> iterator;
      if(high) {
        decompiler=new DecompInterface();if(!decompiler.openProgram(currentProgram))throw new Exception(decompiler.getLastMessage());
        DecompileResults result=decompiler.decompileFunction(f,timeout,monitor);
        if(!result.decompileCompleted()||result.getHighFunction()==null)throw new Exception(result.getErrorMessage());
        iterator=result.getHighFunction().getPcodeOps();
      } else {
        InstructionIterator instructions=currentProgram.getListing().getInstructions(f.getBody(),true);
        BasicBlockModel model=new BasicBlockModel(currentProgram);
        iterator=new Iterator<PcodeOp>() { PcodeOp[] local=new PcodeOp[0];int pos=0;
          public boolean hasNext(){while(pos>=local.length&&instructions.hasNext()){local=instructions.next().getPcode();pos=0;}return pos<local.length;}
          public PcodeOp next(){if(!hasNext())throw new NoSuchElementException();return local[pos++];}
        };
      }
      BasicBlockModel model=new BasicBlockModel(currentProgram);
      while(iterator.hasNext()) {monitor.checkCancelled();PcodeOp op=iterator.next();if(index++<offset)continue;
        Map<String,Object> row=pcode(op);
        if(!high){CodeBlock block=model.getFirstCodeBlockContaining(op.getSeqnum().getTarget(),monitor);if(block!=null)row.put("basicBlock",a(block.getFirstStartAddress()));}
        int size=new Gson().toJson(row).getBytes(java.nio.charset.StandardCharsets.UTF_8).length;
        if(detailOffset>=0) {String text=new Gson().toJson(row);int end=Math.min(text.length(),detailOffset+detailLimit);if(end<text.length()&&Character.isHighSurrogate(text.charAt(end-1)))end--;if(end==detailOffset&&end<text.length())end=Math.min(text.length(),end+2);return m("text",text.substring(Math.min(detailOffset,text.length()),end),"nextOffset",end<text.length()?end:null);}
        if(size>32768){Map<String,Object> preview=new LinkedHashMap<>();for(String key:Arrays.asList("opcode","sequence","address","addressSpace","basicBlock"))if(row.containsKey(key))preview.put(key,row.get(key));preview.put("truncated",true);preview.put("detailAvailable",true);row=preview;size=new Gson().toJson(row).length();}
        if(rows.size()>=limit||bytes+size>2097152)return m("operations",rows,"nextOffset",index-1);
        rows.add(row);bytes+=size;
      }
      return m("operations",rows);
    } finally {if(decompiler!=null)decompiler.dispose();}
  }
  List<Object> refs(ReferenceIterator it) {List<Object> out=new ArrayList<>();while(it.hasNext()){Reference r=it.next();out.add(m("from",a(r.getFromAddress()),"to",a(r.getToAddress()),"fromSpace",space(r.getFromAddress()),"toSpace",space(r.getToAddress()),"type",r.getReferenceType().toString()));}return out;}
  Map<String,Object> metadata(String path) throws Exception {
    List<Object> sections=new ArrayList<>(),segments=new ArrayList<>(),functions=new ArrayList<>(),strings=new ArrayList<>(),symbols=new ArrayList<>(),imports=new ArrayList<>(),exports=new ArrayList<>();
    for(MemoryBlock b:currentProgram.getMemory().getBlocks()) {
      String perm=(b.isRead()?"r":"-")+(b.isWrite()?"w":"-")+(b.isExecute()?"x":"-");
      sections.add(m("name",b.getName(),"address",a(b.getStart()),"addressSpace",space(b.getStart()),"offset","0x0","size",Long.toString(b.getSize()),"vsize",Long.toString(b.getSize()),"permissions",perm,"type","Ghidra Memory Block","source","ghidra-memory-block"));
      for(MemoryBlockSourceInfo src:b.getSourceInfos()) {boolean file=src.getFileBytes().isPresent(); long offset=file?src.getFileBytes().get().getFileOffset()+src.getFileBytesOffset():0;
        segments.add(m("name",b.getName(),"address",a(src.getMinAddress()),"addressSpace",space(src.getMinAddress()),"offset",hex(offset),"size",Long.toString(file?src.getLength():0),"fileSize",Long.toString(file?src.getLength():0),"virtualSize",Long.toString(src.getLength()),"vsize",Long.toString(src.getLength()),"permissions",perm,"mapping",file?"file-backed":!b.isInitialized()?"zero-fill":"unmapped","type","Ghidra FileBytes mapping","source","ghidra-memory-source"));
      }
    }
    FunctionIterator fi=currentProgram.getFunctionManager().getFunctions(true);while(fi.hasNext())functions.add(function(fi.next()));
    DataIterator di=currentProgram.getListing().getDefinedData(true);while(di.hasNext()){Data d=di.next();if(d.hasStringValue()&&d.getValue() instanceof String){String text=(String)d.getValue();strings.add(m("address",a(d.getAddress()),"size",d.getLength(),"length",text.length(),"string",text,"type",d.getDataType().getName()));}}
    SymbolIterator si=currentProgram.getSymbolTable().getAllSymbols(true);while(si.hasNext()){Symbol sym=si.next();if(!sym.getAddress().isMemoryAddress()&&!sym.isExternal())continue;Map<String,Object> row=m("name",sym.getName(true),"address",a(sym.getAddress()),"addressSpace",space(sym.getAddress()),"type",sym.getSymbolType().toString());symbols.add(row);if(sym.isExternal())imports.add(m("name",sym.getName(true),"addressSpace",space(sym.getAddress()),"type",sym.getSymbolType().toString()));else if(currentProgram.getSymbolTable().isExternalEntryPoint(sym.getAddress()))exports.add(row);}
    AddressIterator entry=currentProgram.getSymbolTable().getExternalEntryPointIterator();Address ea=entry.hasNext()?entry.next():null;
    Map<String,Object> info=m("path",path,"name",Paths.get(path).getFileName().toString(),"format",currentProgram.getExecutableFormat(),"arch",currentProgram.getLanguage().getProcessor().toString(),"bits",currentProgram.getLanguage().getLanguageDescription().getSize(),"endian",currentProgram.getLanguage().isBigEndian()?"big":"little","entry",ea==null?"0x0":a(ea),"base",a(currentProgram.getImageBase()),"addressSpace",space(currentProgram.getImageBase()),"languageId",currentProgram.getLanguageID().toString(),"compilerSpec",currentProgram.getCompilerSpec().getCompilerSpecID().toString(),"size",Long.toString(Files.size(Paths.get(path))),"engineVersion",Application.getApplicationVersion(),"engineId","ghidra","decompilerAvailable",true);
    return m("info",info,"functions",functions,"sections",sections,"segments",segments,"strings",strings,"symbols",symbols,"imports",imports,"exports",exports);
  }
  Map<String,Object> bundle(Function f,int timeout) throws Exception {
    long bundleStart=System.nanoTime(); double nativeDecompileMs=0; Set<Address> switches=new HashSet<>();
    List<Object> low=new ArrayList<>(),high=new ArrayList<>(),annotations=new ArrayList<>();InstructionIterator ii=currentProgram.getListing().getInstructions(f.getBody(),true);while(ii.hasNext()){Instruction inst=ii.next();for(PcodeOp op:inst.getPcode())low.add(pcode(op));}
    Map<String,Object> decompile;DecompInterface decompiler=new DecompInterface();
    try {
      if(!decompiler.openProgram(currentProgram))throw new Exception(decompiler.getLastMessage());
      long nativeStart=System.nanoTime(); DecompileResults result=decompiler.decompileFunction(f,timeout,monitor); nativeDecompileMs=(System.nanoTime()-nativeStart)/1000000.0;
      if(!result.decompileCompleted()||result.getDecompiledFunction()==null) throw new Exception(result.getErrorMessage());
      // Build display text and ranges from the SAME PrettyPrinter lines and tokens (UTF-16).
      StringBuilder code=new StringBuilder();PrettyPrinter printer=new PrettyPrinter(f,result.getCCodeMarkup(),null);
      for(ClangLine line:printer.getLines()) {code.append(line.getIndentString());for(ClangToken token:line.getAllTokens()) {int start=code.length();code.append(token.getText());Map<String,Object> ann=m("start",start,"end",code.length(),"coordinateEncoding","utf16","type",token.isVariableRef()?"variable":"syntax_highlight","name",token.getText(),"syntaxHighlight",Integer.toString(token.getSyntaxType()));Address addr=token.getMinAddress();if(addr!=null){ann.put("offset",a(addr));ann.put("addressSpace",space(addr));}PcodeOp op=token.getPcodeOp();if(token instanceof ClangFuncNameToken && op!=null && op.getOpcode()==PcodeOp.CALL && op.getNumInputs()>0){Address target=op.getInput(0).getAddress();ann.put("offset",a(target));ann.put("addressSpace",space(target));ann.put("type","function_name");annotations.add(m("start",start,"end",code.length(),"coordinateEncoding","utf16","type","offset","offset",a(op.getSeqnum().getTarget()),"addressSpace",space(op.getSeqnum().getTarget())));}annotations.add(ann);}code.append('\n');}
      if(result.getHighFunction()!=null){for(JumpTable table:result.getHighFunction().getJumpTables())switches.add(table.getSwitchAddress());Iterator<PcodeOpAST> ops=result.getHighFunction().getPcodeOps();while(ops.hasNext())high.add(pcode(ops.next()));}
      decompile=m("code",code.toString(),"rawCode",result.getDecompiledFunction().getC(),"annotations",annotations,"addressMap",m());
    } catch(Exception ex) {decompile=m("error",ex.toString());} finally {decompiler.dispose();}
    Map<String,Object> graph=cfg(f,switches);List<Object> nodes=new ArrayList<>(),edges=new ArrayList<>(),unresolved=new ArrayList<>();Set<Function> related=new LinkedHashSet<>();related.add(f);related.addAll(f.getCalledFunctions(monitor));related.addAll(f.getCallingFunctions(monitor));for(Function r:related)nodes.add(m("address",a(r.getEntryPoint()),"addressSpace",space(r.getEntryPoint()),"name",r.getName()));for(Function r:f.getCalledFunctions(monitor))edges.add(m("source",a(f.getEntryPoint()),"target",a(r.getEntryPoint()),"sourceSpace",space(f.getEntryPoint()),"targetSpace",space(r.getEntryPoint())));for(Function r:f.getCallingFunctions(monitor))edges.add(m("source",a(r.getEntryPoint()),"target",a(f.getEntryPoint()),"sourceSpace",space(r.getEntryPoint()),"targetSpace",space(f.getEntryPoint())));
    InstructionIterator calls=currentProgram.getListing().getInstructions(f.getBody(),true);while(calls.hasNext()){Instruction i=calls.next();if(i.getFlowType().isCall()&&i.getFlows().length==0)unresolved.add(m("source",a(f.getEntryPoint()),"callSite",a(i.getAddress())));}
    List<Object> outRefs=new ArrayList<>();AddressIterator addresses=f.getBody().getAddresses(true);while(addresses.hasNext()){for(Reference r:currentProgram.getReferenceManager().getReferencesFrom(addresses.next()))outRefs.add(m("from",a(r.getFromAddress()),"to",a(r.getToAddress()),"type",r.getReferenceType().toString()));}
    List<Object> irText=new ArrayList<>();for(Object op:low){Map<?,?> row=(Map<?,?>)op;irText.add(m("address",row.get("address"),"text",new Gson().toJson(op)));}
    return m("instructions",instructions(f.getBody()),"graph",graph,"callGraph",m("nodes",nodes,"edges",edges,"unresolved",unresolved),"decompile",decompile,"ir",m("language","pcode","instructions",irText,"pcode",low,"high",high),"xrefsTo",refs(currentProgram.getReferenceManager().getReferencesTo(f.getEntryPoint())),"xrefsFrom",outRefs,"timings",m("nativeDecompileMs",nativeDecompileMs,"queryExportMs",(System.nanoTime()-bundleStart)/1000000.0-nativeDecompileMs));
  }
  void nativeProbe() throws Exception {
    Language language=DefaultLanguageService.getLanguageService().getLanguage(new LanguageID("x86:LE:64:default"));
    ProgramDB program=new ProgramDB("BinaryStudioNativeProbe",language,language.getDefaultCompilerSpec(),this);
    DecompInterface decompiler=new DecompInterface();int transaction=program.startTransaction("static native decompiler probe");
    try {
      Address start=program.getAddressFactory().getDefaultAddressSpace().getAddress(0x1000);
      program.getMemory().createInitializedBlock("probe",start,new java.io.ByteArrayInputStream(new byte[]{(byte)0xc3}),1,monitor,false);
      FlatProgramAPI api=new FlatProgramAPI(program,monitor);api.disassemble(start);Function function=api.createFunction(start,"binary_studio_probe");
      if(!decompiler.openProgram(program))throw new Exception("Native decompiler failed: "+decompiler.getLastMessage());
      DecompileResults result=decompiler.decompileFunction(function,10,monitor);
      if(!result.decompileCompleted()||result.getDecompiledFunction()==null)throw new Exception("Native decompiler failed: "+result.getErrorMessage());
    } finally {decompiler.dispose();program.endTransaction(transaction,false);program.release(this);}
  }
  public void run() throws Exception {
    String[] args=getScriptArgs();String output=args[0],request=args[1],session=args[2],operation=args[3],path=args[4];
    Map<String,Object> envelope=m("schemaVersion",1,"requestId",request,"sessionId",session,"engineId","ghidra","engineVersion",Application.getApplicationVersion(),"operation",operation,"status","success","warnings",new ArrayList<>(),"errors",new ArrayList<>());
    try {
      Object data;
      if(operation.equals("probe")){nativeProbe();List<Object> languages=new ArrayList<>();for(LanguageDescription l:DefaultLanguageService.getLanguageService().getLanguageDescriptions(false)){List<String> compilers=new ArrayList<>();for(CompilerSpecDescription c:l.getCompatibleCompilerSpecDescriptions())compilers.add(c.getCompilerSpecID().toString());languages.add(m("id",l.getLanguageID().toString(),"processor",l.getProcessor().toString(),"compilers",compilers));}data=m("languages",languages,"nativeDecompilerVerified",true,"javaVersion",System.getProperty("java.version"),"javaHome",System.getProperty("java.home"));}
      else {if(currentProgram==null)throw new Exception("No imported Program");if(analysisTimeoutOccurred())throw new Exception("Ghidra automatic analysis timed out");
        if(operation.equals("configure")) {
          ghidra.app.plugin.core.analysis.AutoAnalysisManager.getAnalysisManager(currentProgram).initializeOptions();
          ghidra.framework.options.Options options=currentProgram.getOptions(Program.ANALYSIS_PROPERTIES);
          com.google.gson.JsonObject requested=com.google.gson.JsonParser.parseString(args[5]).getAsJsonObject();
          for(String name:requested.keySet()) {
            if(!options.getOptionNames().contains(name))throw new Exception("Unknown Ghidra analysis option: "+name);
            com.google.gson.JsonPrimitive item=requested.getAsJsonPrimitive(name);
            if(item.isBoolean())options.setBoolean(name,item.getAsBoolean());
            else if(item.isString())options.setString(name,item.getAsString());
            else throw new Exception("Unsupported Ghidra analysis option type: "+name);
          }
          data=m("applied",requested.keySet());
        }
        else if(operation.equals("metadata"))data=metadata(path);
        else if(operation.equals("function")){Function f=currentProgram.getFunctionManager().getFunctionAt(toAddr(args[5]));if(f==null)throw new Exception("Function Not Found");data=bundle(f,Integer.parseInt(args[6]));}
        else if(operation.equals("irPage")){Function f=currentProgram.getFunctionManager().getFunctionAt(toAddr(args[5]));if(f==null)throw new Exception("Function Not Found");data=irPage(f,args[6].equals("high"),Integer.parseInt(args[7]),Integer.parseInt(args[8]),Integer.parseInt(args[9]),args.length>10?Integer.parseInt(args[10]):-1,args.length>11?Integer.parseInt(args[11]):32768);}
        else if(operation.equals("linear")){List<Object> list=new ArrayList<>();InstructionIterator it=currentProgram.getListing().getInstructions(toAddr(args[5]),true);int remaining=Integer.parseInt(args[6]);while(remaining-->0&&it.hasNext())list.add(instruction(it.next()));data=list;}
        else if(operation.equals("refs")){Address addr=toAddr(args[5]);data=m("to",refs(currentProgram.getReferenceManager().getReferencesTo(addr)),"from",new ArrayList<>());List<Object> list=new ArrayList<>();for(Reference r:currentProgram.getReferenceManager().getReferencesFrom(addr))list.add(m("from",a(r.getFromAddress()),"to",a(r.getToAddress()),"type",r.getReferenceType().toString()));((Map<String,Object>)data).put("from",list);}
        else throw new Exception("Unknown operation");
      }
      envelope.put("data",data);
    }catch(Exception ex){if(operation.equals("configure")){setHeadlessContinuationOption(HeadlessContinuationOption.ABORT);envelope.put("operation","metadata");}envelope.put("status","failed");envelope.put("errors",Arrays.asList(ex.toString()));}
    Files.writeString(Paths.get(output),new Gson().toJson(envelope),java.nio.charset.StandardCharsets.UTF_8);
  }
}
