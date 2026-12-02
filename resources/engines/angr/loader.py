"""CLE metadata from the actual main object, without implicit Blob fallback."""
from pathlib import Path
from protocol import WorkerError, hx


def binary_type(obj):
    kind=type(obj).__name__.lower()
    if kind=='elf':
        return 'elf-relocatable' if obj.is_relocatable else ('elf-shared' if obj.pic else 'elf-executable')
    return {'pe':'pe','macho':'mach-o'}.get(kind,'unknown')


def info(project, path, version):
    obj=project.loader.main_object
    return {'engineId':'angr','addressSpace':'ram','path':str(path),'name':Path(path).name,
            'format':type(obj).__name__,'arch':project.arch.name,'bits':project.arch.bits,
            'entry':hx(project.entry),'base':hx(obj.mapped_base),'linkedBase':hx(obj.linked_base),
            'mappedBase':hx(obj.mapped_base),'endian':'little' if 'LE' in str(project.arch.memory_endness) else 'big',
            'size':str(Path(path).stat().st_size),'engineVersion':version,'decompilerAvailable':True}


def permissions(region):
    return ''.join(c if getattr(region,key,False) else '-' for key,c in [('is_readable','r'),('is_writable','w'),('is_executable','x')])


def sections(project):
    return [{'addressSpace':'ram','source':'cle-main-object','name':str(s.name),'address':hx(s.vaddr),
             'offset':hx(s.offset),'size':str(0 if getattr(s,'type',None)=='SHT_NOBITS' else s.filesize),'vsize':str(s.memsize),'permissions':permissions(s),
             'type':type(s).__name__} for s in project.loader.main_object.sections]


def segments(project):
    obj=project.loader.main_object
    # ET_REL has no authoritative whole-file VA mapping. Retain the explicit limitation.
    if getattr(obj,'is_relocatable',False):
        raise WorkerError('UnsupportedCapability','ELF ET_REL unique file mappings are unsupported','unsupported')
    regions=list(obj.segments)
    if not regions: regions=[s for s in obj.sections if getattr(s,'occupies_memory',False)]
    result=[]
    for i,s in enumerate(regions):
        if not s.memsize: continue
        result.append({'addressSpace':'ram','source':'cle-main-object','name':str(getattr(s,'name',None) or f'load_{i}'),
                       'address':hx(s.vaddr),'offset':hx(s.offset),'size':str(s.filesize),
                       'vsize':str(s.memsize),'fileSize':str(s.filesize),'virtualSize':str(s.memsize),
                       'permissions':permissions(s),'mapping':'file-backed' if s.filesize else 'zero-fill'})
    return result
