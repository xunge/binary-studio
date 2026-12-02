"""Import checks plus a controlled CFG and decompiler capability probe."""
import importlib
import importlib.metadata
import platform
import tempfile
from pathlib import Path
from fixture import elf_fixture


def dependencies():
    versions={};imports={}
    for name in ('angr','cle','archinfo','pyvex','capstone'):
        importlib.import_module(name)
        versions[name]=importlib.metadata.version(name)
        imports[name]=name
    for name in ('claripy','ailment'):
        try:
            importlib.import_module(name)
            versions[name]=importlib.metadata.version(name)
            imports[name]=name
        except (ImportError,importlib.metadata.PackageNotFoundError):
            module=importlib.import_module('angr.'+name)
            if name=='claripy':
                # angr 10's Rust-backed claripy is actually exercised, not assumed.
                value=module.BVS('binary_studio_probe',8)
                if value.size()!=8: raise RuntimeError('Integrated claripy expression probe failed')
            versions[name]=versions['angr']+' (integrated in angr)'
            imports[name]='angr.'+name
    return versions,imports


def detect():
    import angr
    versions,imports=dependencies()
    with tempfile.TemporaryDirectory(prefix='binary-studio-angr-probe-') as tmp:
        path=Path(tmp)/'controlled.elf';path.write_bytes(elf_fixture())
        p=angr.Project(str(path),auto_load_libs=False)
        cfg=p.analyses.CFGFast(normalize=True,data_references=True)
        function=p.kb.functions.get(p.entry)
        cfg_ok=function is not None and len(function.block_addrs_set)>=3
        dec=p.analyses.Decompiler(function,cfg=cfg.model) if cfg_ok else None
        code=getattr(getattr(dec,'codegen',None),'text','')
        decomp_ok=bool(code and 'return' in code)
        if not cfg_ok or not decomp_ok: raise RuntimeError('Controlled ELF CFG/decompiler self-test failed')
    return {'pythonVersion':platform.python_version(),'pythonArchitecture':platform.machine(),'versions':versions,
            'dependencyImports':imports,'verified':{'cfg':cfg_ok,'decompiler':decomp_ok},
            'architectures':['AMD64'],'formats':['ELF'],'supportedAnalysisModes':['fast'],
            'diagnostic':'Verified controlled AMD64 ELF CFGFast and real angr decompiler. Other formats require separate real-sample validation; Unicorn is optional and unused.'}
