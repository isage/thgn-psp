import struct


class PspImport():
    def __init__(self, name, flags, esize, vcount, fcount, nids, funcs, variables):
        self.name = name
        self.flags = flags
        self.esize = esize
        self.vcount = vcount
        self.fcount = fcount
        self.nids = nids
        self.funcs = funcs
        self.variables = variables

