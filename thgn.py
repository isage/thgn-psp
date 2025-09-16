import sys

sys.path[0:0] = ['.', '..']

from elftools.elf.elffile import ELFFile
from elftools.elf.sections import Section
#from elftools.elf.constants import (P_FLAGS, RH_FLAGS, SH_FLAGS, SUNW_SYMINFO_FLAGS, VER_FLAGS)
import inspect
import struct
import os
from pspimport import PspImport
from templates import makefiletpl, maintpl, exportstpl, exportfunctpl, hookdeclaretpl, hooksettpl, hooksetsyscalltpl, libhooktpl

def process_import(file, offset, pimport, out_exports_f, out_main_f):
    file.seek(offset + pimport.name)
    libname = file.read(32).split(b"\x00")[0].decode('ascii')
    syscall = pimport.flags & 0x40000000 != 0
    weak = pimport.flags & 0x00080000 != 0
    print("{} - 0x{:08X}".format(libname, pimport.flags))

    file.seek(offset + pimport.nids)

    nids = [struct.unpack("<I", file.read(4))[0] for i in range(0, pimport.fcount * 4, 4)]

    retval = {}
    retval['exports'] = ""
    retval['hookset'] = {}
    retval['hookset']['lib'] = libname
    retval['hookset']['hooks'] = ""
    retval['hookdeclare'] = ""
    retval['hooksetimmediate'] = ""

    for nid in nids:
        if syscall:
            retval['exports'] += exportfunctpl.format(libname,nid)

        # todo: hook immediate if not weak
        # todo: hook on module load if weak
        if not weak:
            retval['hookdeclare'] += hookdeclaretpl.format(libname,nid)
            if syscall:
                retval['hooksetimmediate'] += hooksetsyscalltpl.format(libname,nid)
            else:
                retval['hooksetimmediate'] += hooksettpl.format(libname,nid)
        else:
            retval['hookdeclare'] += hookdeclaretpl.format(libname,nid)
            if syscall:
                retval['hookset']['hooks'] += hooksetsyscalltpl.format(libname,nid)
            else:
                retval['hookset']['hooks'] += hooksettpl.format(libname,nid)

    return retval



def process_file(filename, outdir):
    print('Processing file:', filename)
    with open(filename, 'rb') as f:
        elffile = ELFFile(f)

        os.mkdir(outdir)
        out_makefile_f = open(outdir+"/Makefile", "w+")
        out_makefile_f.write(makefiletpl)

        out_exports_f = open(outdir+"/exports.exp", "w+")
        out_main_f = open(outdir+"/main.c", "w+")

        offset = 0xFFFFFFFF;
        for seg in ELFFile(f).iter_segments():
            if (seg['p_offset'] < offset):
                offset = seg['p_offset']


        moduleinfo_name = '.rodata.sceModuleInfo'
        moduleinfo = elffile.get_section_by_name(moduleinfo_name)

        modulename = moduleinfo.data()[4:32].split(b"\x00")[0].decode('ascii')

        libstub_name = '.lib.stub'
        libstub = elffile.get_section_by_name(libstub_name)

        i = 0
        imports = []
        while (i < len(libstub.data())):
            if (libstub.data()[i+8] == 5):
                imports += [PspImport(*struct.unpack('<IIBBHII',libstub.data()[i:i+20]), 0)]
                i+=20
            else:
                imports += [PspImport(*struct.unpack('<IIBBHIII',libstub.data()[i:i+24]))]
                i+=24

        exports = ""
        hookdeclare = ""
        hookset = ""
        hooksetlibs = ""
        for pimport in imports:
            ret = process_import(f, offset, pimport, out_exports_f, out_main_f)
            exports += ret['exports']
            hookdeclare += ret['hookdeclare']
            hookset += ret['hooksetimmediate']
            if (ret['hookset']['hooks'] != ""):
                hooksetlibs += libhooktpl.format(ret['hookset']['lib'],ret['hookset']['hooks'])

        out_exports_f.write(exportstpl.format(exports))

        # todo: hook immediate if not weak
        # todo: hook on module load if weak
        out_main_f.write(maintpl.format(hookdeclare, modulename, hookset, hooksetlibs))



if __name__ == '__main__':
    if len(sys.argv) < 3:
        print("thgn.py <IN.ELF> <out directory>")
    else:
        process_file(sys.argv[1], sys.argv[2])
