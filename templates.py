import inspect

makefiletpl = inspect.cleandoc("""
    TARGET = thgn
    OBJS = main.o exports.o

    CFLAGS = -O2 -Os -G0 -Wall -fshort-wchar -fno-pic -mno-check-zero-division
    CXXFLAGS = $(CFLAGS) -fno-exceptions -fno-rtti
    ASFLAGS = $(CFLAGS)

    BUILD_PRX = 1
    PRX_EXPORTS = exports.exp

    USE_KERNEL_LIBC = 1
    USE_KERNEL_LIBS = 1

    LIBS = -lpspsystemctrl_kernel -lpsploadcore_kernel

    PSPSDK = $(shell psp-config --pspsdk-path)
    include $(PSPSDK)/lib/build_prx.mak
""")

maintpl = inspect.cleandoc("""
#include <pspsdk.h>
#include <pspkernel.h>
#include <pspctrl.h>

#include <stdio.h>
#include <string.h>

typedef struct SceKernelLoadExecVSHParam {{
        SceSize size;
        SceSize args;
        void * argp;
        const char * key;
        u32 vshmain_args_size;
        void *vshmain_args;
        char *configfile;
        u32 unk4;
        u32 unk5;
}} SceKernelLoadExecVSHParam;

#include <systemctrl.h>

PSP_MODULE_INFO("THGN", 0x1007, 1, 0);

#define JR_RA 0x03E00008
#define SYSCALL(n) ((n << 6)|0x0000000C)

#define MAKE_SYSCALL_FUNCTION(a, n) \\
{{ \\
        u32 _func_ = a; \\
        _sw(JR_RA, _func_); \\
        _sw(SYSCALL(n), _func_ + 4); \\
}}


static u32 MakeSyscallStub(void *function) {{
  SceUID block_id = sceKernelAllocPartitionMemory(PSP_MEMORY_PARTITION_USER, "", PSP_SMEM_High, 2 * sizeof(u32), NULL);
  u32 stub = (u32)sceKernelGetBlockHeadAddr(block_id);
  MAKE_SYSCALL_FUNCTION(stub, sctrlKernelQuerySystemCall(function));
  return stub;
}}

s32 sceKernelGetModuleIdListForKernel(SceUID *modIdList, u32 size, u32 *modCount, u32 userModsOnly);

u32 sctrlHENFindFunctionOnSystem(const char *libname, u32 nid) {{
    SceUID mod_list[128] = {{0}};
    u32 mod_count = 0;
    s32 res = sceKernelGetModuleIdListForKernel(mod_list, 128, &mod_count, 0);

    if (res != 0) {{
        return 0;
    }}

    for (int i = 0; i < mod_count; i++) {{
        SceUID mod_id = mod_list[i];
        SceModule* mod = sceKernelFindModuleByUID(mod_id);
        u32 fn = sctrlHENFindFunctionInMod(mod, libname, nid);

        if (fn != 0) {{
            return fn;
        }}
    }}

    // Not Found
    return 0;
}}



static STMOD_HANDLER previous;

#define str(x) #x

#define DECLARE_HOOK_FUNC(lib, nid) \\
int (* lib ## _ ## nid ## _org)(int r0, int r1, int r2, int r3, int r4, int r5, int r6, int r7, int r8, int r9, int r10, int r11, int r12); \\
int lib ## _ ## nid ## _patched(int r0, int r1, int r2, int r3, int r4, int r5, int r6, int r7, int r8, int r9, int r10, int r11, int r12) \\
{{ \\
    int ret; \\
    printf(str(lib ## _ ## nid) "(0x%08X, 0x%08X, 0x%08X, 0x%08X)\\n", r0,r1,r2,r3); \\
    ret = lib ## _ ## nid ## _org (r0, r1, r2, r3, r4, r5, r6, r7, r8, r9, r10, r11, r12); \\
    printf(str(lib ## _ ## nid) " (0x%08X, 0x%08X, 0x%08X, 0x%08X): 0x%08X\\n",r0,r1,r2,r3, ret); \\
    return ret; \\
}}

#define HOOK_FUNC(mod, lib, nid) \\
  lib ## _ ## nid ## _org = (void *) sctrlHENFindFunctionOnSystem(#lib, nid); \\
  sctrlHENHookImportByNID(mod, #lib, nid, (void*) lib ## _ ## nid ## _patched, 0);

#define HOOK_FUNC_SYSCALL(mod, lib, nid) \\
  lib ## _ ## nid ## _org = (void *) sctrlHENFindFunctionOnSystem(#lib, nid); \\
  sctrlHENHookImportByNID(mod, #lib, nid, (void*) MakeSyscallStub(lib ## _ ## nid ## _patched), 0);

#define HOOK_FUNC_LATER(mainmod, mod, lib, nid) \\
  lib ## _ ## nid ## _org = (void *) sctrlHENFindFunctionInMod(mod, #lib, nid); \\
  sctrlHENHookImportByNID(mainmod, #lib, nid, (void*) lib ## _ ## nid ## _patched, 0);

#define HOOK_FUNC_SYSCALL_LATER(mainmod, mod, lib, nid) \\
  lib ## _ ## nid ## _org = (void *) sctrlHENFindFunctionInMod(mod, #lib, nid); \\
  sctrlHENHookImportByNID(mainmod, #lib, nid, (void*) MakeSyscallStub(lib ## _ ## nid ## _patched), 0);

{}

static SceModule *mainmod = NULL;

int OnModuleStart(SceModule *mod) {{
  if (strcmp(mod->modname, "{}") == 0) {{
    mainmod = mod;

{}

    // Clear caches
    sceKernelDcacheWritebackAll();
    sceKernelIcacheClearAll();
  }}
  else {{
    // iterate through libs and run hooks
    int i = 0;
    while (i < mod->stub_size) {{
        SceLibraryStubTable *stub = (SceLibraryStubTable *)(mod->stub_top + i);

        {}

        i += (stub->len * 4);
    }}

  }}

  if (!previous)
    return 0;

  return previous(mod);
}}

int module_start(SceSize args, void *argp) {{
  previous = sctrlHENSetStartModuleHandler(OnModuleStart);
  return 0;
}}


""")

exportstpl = inspect.cleandoc("""
PSP_BEGIN_EXPORTS

PSP_EXPORT_START(syslib, 0, 0x8000)
PSP_EXPORT_FUNC(module_start)
PSP_EXPORT_VAR(module_info)
PSP_EXPORT_END

PSP_EXPORT_START(THGNLib, 0, 0x4001)

{}
PSP_EXPORT_END

PSP_END_EXPORTS
""")

libhooktpl = inspect.cleandoc("""
        if (stub->libname && strcmp(stub->libname, "{}") == 0) {{
            {}

            sceKernelDcacheWritebackAll();
            sceKernelIcacheClearAll();

            break;
        }}
""")

exportfunctpl = "PSP_EXPORT_FUNC({}_0x{:08X}_patched)\n"

hookdeclaretpl = "DECLARE_HOOK_FUNC({}, 0x{:08X});\n"
hooksettpl = "    HOOK_FUNC(mod, {}, 0x{:08X});\n"
hooksetsyscalltpl = "    HOOK_FUNC_SYSCALL(mod, {}, 0x{:08X});\n"
hooksetlatertpl = "    HOOK_FUNC_LATER(mainmod, mod, {}, 0x{:08X});\n"
hooksetsyscalllatertpl = "    HOOK_FUNC_SYSCALL_LATER(mainmod, mod, {}, 0x{:08X});\n"
